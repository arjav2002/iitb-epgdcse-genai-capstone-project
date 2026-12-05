#!/usr/bin/env python3
"""
websearch-mcp service (split from cve-intel): vendor/evidence-web tools.
Port 8003, endpoint /mcp. Each read tool returns only the fields an agent needs.

Includes DB-backed vendor reference tools and web_search backed by
Tavily MCP (keyless streamable HTTP endpoint by default). Vendor page fetch
and cache moved to rag-mcp (port 8004).
"""
import json
import os
import re
import traceback
import urllib.parse
from datetime import datetime, date, timedelta, timezone
from decimal import Decimal
from typing import Any, Optional, List

import psycopg
from psycopg.rows import dict_row
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from mcp_util import page, tidy
from mcp.client.streamable_http import streamablehttp_client
from mcp import ClientSession

# --- config ---
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = int(os.getenv("DB_PORT", "1465"))
DB_NAME = os.getenv("DB_NAME", "cve_datastore")
DB_USER = os.getenv("DB_USER", "readonly")
DB_PASS = os.getenv("DB_PASS", "readonly")
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")  # no auth: set 0.0.0.0 only inside a private network
MCP_PORT = int(os.getenv("MCP_PORT", "8003"))

# Tavily MCP: keyless by default; set TAVILY_API_KEY to use account credits.
TAVILY_API_KEY = os.getenv("TAVILY_API_KEY", "<tavilykey>").strip()
TAVILY_MCP_URL = os.getenv("TAVILY_MCP_URL", "https://mcp.tavily.com/mcp/")
if TAVILY_API_KEY and "tavilyApiKey=" not in TAVILY_MCP_URL:
    separator = "&" if "?" in TAVILY_MCP_URL else "?"
    TAVILY_MCP_URL += separator + "tavilyApiKey=" + urllib.parse.quote(TAVILY_API_KEY, safe="")
TAVILY_MCP_HEADERS = {}
if TAVILY_API_KEY:
    TAVILY_MCP_HEADERS["Authorization"] = "Bearer " + TAVILY_API_KEY
else:
    TAVILY_MCP_HEADERS["X-Tavily-Access-Mode"] = os.getenv("TAVILY_ACCESS_MODE", "keyless")

mcp = FastMCP("cve-intel", host=MCP_HOST, port=MCP_PORT, streamable_http_path="/mcp")

# MCP tool hints. The engine gives an agent only read-only tools, or tools that only add
# data and are safe to repeat; every other tool needs human approval.
READ = ToolAnnotations(readOnlyHint=True)


def get_conn(write: bool = False):
    """A read-only session, unless `write`. This server has no write tool."""
    return psycopg.connect(
        host=DB_HOST, port=DB_PORT, dbname=DB_NAME, user=DB_USER, password=DB_PASS,
        row_factory=dict_row, options="" if write else READ_ONLY,
    )


READ_ONLY = "-c default_transaction_read_only=on"

def jdefault(o):
    if isinstance(o, (datetime, date)):
        return o.isoformat()
    if isinstance(o, timedelta):
        return str(o)
    if isinstance(o, Decimal):
        return float(o)
    if isinstance(o, bytes):
        return o.decode("utf-8", "replace")
    if isinstance(o, set):
        return list(o)
    return str(o)


def ok(data: Any) -> str:
    return json.dumps({"ok": True, "data": data}, default=jdefault, ensure_ascii=False)


def err(code: str, message: str, details: Any = None) -> str:
    return json.dumps({"ok": False, "error": {"code": code, "message": message, "details": details}}, default=jdefault, ensure_ascii=False)


def fetch_all(cur, sql, params=None):
    cur.execute(sql, params or ())
    return cur.fetchall()


def normalize_cve(cve_id: str) -> str:
    c = (cve_id or "").strip().upper()
    if c and not c.startswith("CVE-"):
        c = "CVE-" + c
    return c


# --- query relevance (web_search) ---

_ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+|CWE-\d+)\b", re.I)
_CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_STOP = {
    "a", "an", "the", "how", "to", "for", "of", "in", "on", "is", "are",
    "what", "which", "and", "or", "with", "latest", "recent", "cve",
}
_AUTHORITATIVE = (
    "nvd.nist.gov", "cve.org", "access.redhat.com",
    "github.com/advisories", "bugzilla.redhat.com",
)
_MARKERS = (
    "fix", "fixed in", "patch", "upgrade", "mitigation", "workaround",
    "detect", "detection", "scan", "indicator", "exploit", "affected",
)


def _canon(value: str) -> str:
    """Canonical form used for ID / term matching (lowercase, alphanumeric only)."""
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def _query_signals(query: str):
    """Return (ids, terms) extracted from a search query."""
    q = query or ""
    ids = []
    for match in _ID_RE.finditer(q):
        raw = match.group(0).upper()
        value = normalize_cve(raw) if raw.startswith("CVE") else raw
        if value not in ids:
            ids.append(value)

    id_canons = [_canon(i) for i in ids]
    terms = []
    for token in re.findall(r"[a-z0-9][a-z0-9._-]*", q.lower()):
        canon = _canon(token)
        if token in _STOP or token.isdigit() or len(canon) < 2:
            continue
        if canon in id_canons:
            continue
        if token not in terms:
            terms.append(token)
    return ids, terms


def _result_score(result: dict, ids, terms) -> int:
    """Score a Tavily result against the query. 0 means reject."""
    hay = " ".join(
        str(result.get(k) or "")
        for k in ("url", "title", "content", "raw_content")
    )
    canon_hay = _canon(hay)

    # Hard gates for explicit IDs:
    #  - the requested ID must appear somewhere in the result
    #  - a different CVE named in the URL/title means this is a different
    #    vulnerability (Tavily often returns such pages via shared "related
    #    CVEs" sidebars), so reject it regardless of score
    if ids:
        target_ids = [_canon(i) for i in ids]
        if not any(i in canon_hay for i in target_ids):
            return 0
        headline = (result.get("url") or "") + " " + (result.get("title") or "")
        if any(_canon(found.group(0)) not in target_ids for found in _CVE_ID_RE.finditer(headline)):
            return 0
    matched = [t for t in terms if _canon(t) in canon_hay]
    if terms and not matched:
        return 0

    score = 0
    if ids:
        score += 3
    score += min(len(matched), 3)

    title = _canon(result.get("title") or "")
    if any(_canon(t) in title for t in matched):
        score += 1

    url = (result.get("url") or "").lower()
    if any(domain in url for domain in _AUTHORITATIVE):
        score += 1

    hay_lower = hay.lower()
    if any(marker in hay_lower for marker in _MARKERS):
        score += 1
    return score


def _filter_tavily(payload: dict, query: str) -> dict:
    """Keep only results relevant to the query, ranked by score (in place)."""
    ids, terms = _query_signals(query)
    threshold = 3 if ids else 2

    scored = []
    dropped = []
    for result in ((payload.get("results") or []) if isinstance(payload, dict) else []):
        if not isinstance(result, dict):
            dropped.append({"url": None, "title": None, "score": 0})
            continue
        score = _result_score(result, ids, terms)
        if score >= threshold:
            scored.append((score, result))
        else:
            dropped.append({
                "url": result.get("url"),
                "title": result.get("title"),
                "score": score,
            })

    scored.sort(key=lambda pair: pair[0], reverse=True)
    if isinstance(payload, dict) and "results" in payload:
        payload["results"] = [result for _, result in scored]

    return {
        "ids": ids,
        "terms": terms,
        "kept": len(scored),
        "dropped": len(dropped),
        "min_score": threshold,
        "top": [
            {"url": result.get("url"), "title": result.get("title"), "score": score}
            for score, result in scored[:3]
        ],
        "dropped_sample": dropped[:5],
    }


# --- SQL ---
SQL_GET_VENDOR_REFERENCES = r"""
WITH f AS (
  SELECT f.asset_id, si.cpe23, si.purl, si.product_raw, sc.purl AS comp_purl
  FROM app.exposure_finding f
  LEFT JOIN env.software_install si ON si.install_id = f.install_id
  LEFT JOIN env.sbom_component sc ON sc.component_id = f.component_id
  WHERE f.cve_id = %(cve_id)s AND f.status = 'open'
), hit AS (
  SELECT vr.ref_id, true AS installed, count(DISTINCT f.asset_id) AS assets
  FROM f JOIN vuln.vendor_reference vr
    ON (split_part(f.cpe23, ':', 4) || ':' || split_part(f.cpe23, ':', 5)) = ANY (vr.cpe_names)
  GROUP BY vr.ref_id
  UNION ALL
  SELECT vr.ref_id, true, count(DISTINCT f.asset_id)
  FROM f JOIN env.product_alias pa ON pa.product_raw = f.product_raw
  JOIN vuln.vendor_reference vr ON (pa.cpe_vendor || ':' || pa.cpe_product) = ANY (vr.cpe_names)
  GROUP BY vr.ref_id
  UNION ALL
  SELECT vr.ref_id, true, count(DISTINCT f.asset_id)
  FROM f JOIN vuln.vendor_reference vr ON vr.purl_namespace = substring(f.purl FROM '^pkg:rpm/([^/]+)/')
  GROUP BY vr.ref_id
  UNION ALL
  SELECT vr.ref_id, true, count(DISTINCT f.asset_id)
  FROM f JOIN vuln.vendor_reference vr ON vr.ecosystem = split_part(split_part(f.comp_purl, ':', 2), '/', 1)
  GROUP BY vr.ref_id
  UNION ALL
  SELECT vr.ref_id, false, 0
  FROM vuln.cve_cpe_match m JOIN vuln.vendor_reference vr ON (m.vendor || ':' || m.product) = ANY (vr.cpe_names)
  WHERE m.cve_id = %(cve_id)s AND m.vulnerable
), best AS (
  SELECT ref_id, bool_or(installed) AS installed, max(assets) AS assets FROM hit GROUP BY ref_id
)
SELECT vr.technology, vr.category,
       CASE WHEN b.installed THEN 'installed and affected' ELSE 'affected per NVD, not installed' END AS relevance,
       b.assets AS affected_assets,
       replace(replace(vr.cve_url_template, '{cve_id}', %(cve_id)s), '{cve_id_lower}', lower(%(cve_id)s)) AS cve_page_url,
       vr.security_advisories_url, vr.release_notes_url, vr.allowed_domains,
       (SELECT array_agg(r.url ORDER BY r.url) FROM vuln.cve_reference r
         WHERE r.cve_id = %(cve_id)s
           AND lower(regexp_replace(substring(r.url FROM '^https?://([^/:?#]+)'), '^www\.', '')) = ANY (vr.allowed_domains))
         AS cve_links_on_vendor_sites
FROM best b
JOIN vuln.vendor_reference vr ON vr.ref_id = b.ref_id
ORDER BY b.installed DESC, (vr.category = 'product') DESC, b.assets DESC, vr.technology;
"""

SQL_GET_TECHNOLOGY_REFERENCES = r"""
SELECT vr.technology, vr.category, vr.security_advisories_url, vr.cve_url_template, vr.release_notes_url,
       vr.allowed_domains, vr.cves_in_data, vr.references_used, vr.derived_at
FROM vuln.vendor_reference vr
WHERE (%(technology)s::text IS NULL OR vr.technology ILIKE %(technology)s::text)
  AND (%(ci)s::text IS NULL
       OR EXISTS (
         SELECT 1 FROM env.asset a
         JOIN env.software_install si ON si.asset_id = a.asset_id
         LEFT JOIN env.product_alias pa ON pa.product_raw = si.product_raw
         WHERE (a.ci_ref = %(ci)s::text OR a.name = %(ci)s::text)
           AND ((split_part(si.cpe23, ':', 4) || ':' || split_part(si.cpe23, ':', 5)) = ANY (vr.cpe_names)
                OR (pa.cpe_vendor || ':' || pa.cpe_product) = ANY (vr.cpe_names)
                OR substring(si.purl FROM '^pkg:rpm/([^/]+)/') = vr.purl_namespace))
       OR EXISTS (
         SELECT 1 FROM env.asset a
         JOIN env.sbom s ON s.asset_id = a.asset_id
         JOIN env.sbom_component sc ON sc.sbom_id = s.sbom_id
         WHERE (a.ci_ref = %(ci)s::text OR a.name = %(ci)s::text)
           AND split_part(split_part(sc.purl, ':', 2), '/', 1) = vr.ecosystem))
ORDER BY (vr.category = 'product') DESC, vr.technology;
"""

# --- tools ---

@mcp.tool(annotations=READ, description="Vendor links for the technologies a CVE touches: per-CVE vendor page, advisory and release-notes pages, the CVE's own links on vendor sites, and the domains the agent may fetch or search.  5 technologies per call (offset for more).  Notes: Links come from vuln.vendor_reference, derived from the loaded references (psql/vendor_reference.sql).  [evidence-web-mcp | read]")
def get_vendor_references(cve_id: str, offset: int = 0) -> str:
    cve_id = normalize_cve(cve_id)
    keys = ("technology", "relevance", "affected_assets", "cve_page_url", "security_advisories_url", "release_notes_url",
            "allowed_domains", "cve_links_on_vendor_sites")
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = [{k: r.get(k) for k in keys} for r in fetch_all(cur, SQL_GET_VENDOR_REFERENCES, {"cve_id": cve_id})]
            items, more = page(rows, offset, 5)
            return ok({"references": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Vendor links for a technology by name, or for every technology on one CI; 4 per call (offset for more).  [evidence-web-mcp | read]")
def get_technology_references(ci: Optional[str] = None, technology: Optional[str] = None, offset: int = 0) -> str:
    keys = ("technology", "category", "security_advisories_url", "cve_url_template", "release_notes_url", "allowed_domains")
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = [{k: r.get(k) for k in keys} for r in fetch_all(cur, SQL_GET_TECHNOLOGY_REFERENCES, {"ci": ci, "technology": technology})]
            items, more = page(rows, offset, 4)
            return ok({"references": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


async def _tavily_search(query: str, domains: Optional[List[str]] = None):
    async with streamablehttp_client(TAVILY_MCP_URL, headers=TAVILY_MCP_HEADERS) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            # Tavily MCP defaults to a shallow search that returns fuzzy neighbours.
            # Use the same effective settings as the Tavily SDK/UI: advanced depth,
            # 10 candidates, favicons. For explicit IDs, quote them and enable
            # exact_match so the requested entity is actually retrieved.
            args = {
                "query": query,
                "search_depth": "advanced",
                "max_results": 10,
                "include_favicon": True,
            }
            ids, _terms = _query_signals(query)
            if ids:
                quoted = " ".join('"' + i + '"' for i in ids)
                remainder = query
                for i in ids:
                    remainder = re.sub(re.escape(i), " ", remainder, flags=re.I)
                remainder = " ".join(remainder.split())
                args["query"] = (quoted + (" " + remainder if remainder else "")).strip()
                args["exact_match"] = True
            if domains:
                args["include_domains"] = domains
            result = await session.call_tool("tavily_search", args)
            # One canonical payload: structuredContent when present, otherwise
            # the JSON text block. Avoid returning three copies of the same data.
            payload = getattr(result, "structuredContent", None)
            if not isinstance(payload, dict):
                payload = None
                for block in (getattr(result, "content", None) or []):
                    text = getattr(block, "text", None)
                    if not text:
                        continue
                    try:
                        candidate = json.loads(text)
                    except (TypeError, ValueError):
                        continue
                    if isinstance(candidate, dict):
                        payload = candidate
                        break
            if payload is None:
                payload = {"results": []}
            return {
                "isError": bool(getattr(result, "isError", False)),
                "query_sent": args["query"],
                "payload": payload,
            }


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True), description="Search the web via Tavily for fresh, relevant vendor/advisory evidence when known links are dead, missing, or incomplete. Results are scoped to the supplied domains and filtered for relevance; each result has its title, URL and the first 300 characters of its text; pass the URLs to fetch_reference on rag-mcp.  Notes: Tavily provides current public-web coverage without operating a crawler; results are untrusted data, not a source of truth.  [evidence-web-mcp | read]")
async def web_search(query: str, domains: list) -> str:
    try:
        doms = domains if isinstance(domains, list) else ([domains] if domains else [])
        searched = await _tavily_search(query, doms or None)
        payload = searched["payload"]
        relevance = _filter_tavily(payload, query)
        if searched["isError"]:
            return err("UPSTREAM", "Tavily search failed", {"query_sent": searched["query_sent"]})
        return ok({
            "answer": payload.get("answer"),
            "results": [{"title": r.get("title"), "url": r.get("url"), "content": (tidy(r.get("content")) or "")[:300]}
                        for r in payload.get("results") or []],
            "dropped_as_irrelevant": relevance.get("dropped"),
        })
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
