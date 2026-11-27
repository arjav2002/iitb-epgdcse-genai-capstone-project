#!/usr/bin/env python3
"""
cve-mcp service (split from cve-intel): CVE, threat intel, ATT&CK/CWE/CAPEC, scoring, policy, and assessment writes.
Port 8001, endpoint /mcp. Self-contained (no shared modules).
"""
import json
import os
import hashlib
import traceback
from datetime import datetime, date, timezone
from decimal import Decimal
from typing import Any, Literal, Optional

import psycopg
from psycopg.rows import dict_row
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

# --- config ---
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = int(os.getenv("DB_PORT", "1465"))
DB_NAME = os.getenv("DB_NAME", "cve_datastore")
DB_USER = os.getenv("DB_USER", "readonly")
DB_PASS = os.getenv("DB_PASS", "readonly")
MCP_HOST = os.getenv("MCP_HOST", "0.0.0.0")
MCP_PORT = int(os.getenv("MCP_PORT", "8001"))

mcp = FastMCP("cve-intel", host=MCP_HOST, port=MCP_PORT, streamable_http_path="/mcp")

# MCP tool hints. The engine gives an agent only read-only tools, or tools that only add
# data and are safe to repeat; every other tool needs human approval.
READ = ToolAnnotations(readOnlyHint=True)

# The remediation decisions a draft can record. Governance rules match on these values.
Decision = Literal["patch", "mitigate", "defer", "accept_risk"]


def get_conn():
    return psycopg.connect(
        host=DB_HOST, port=DB_PORT, dbname=DB_NAME, user=DB_USER, password=DB_PASS,
        row_factory=dict_row,
    )


def jdefault(o):
    if isinstance(o, (datetime, date)):
        return o.isoformat()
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


def fetch_one(cur, sql, params=None):
    cur.execute(sql, params or ())
    return cur.fetchone()


def normalize_cve(cve_id: str) -> str:
    c = (cve_id or "").strip().upper()
    if c and not c.startswith("CVE-"):
        c = "CVE-" + c
    return c


# --- read tools ---

PAGE_CHARS = int(os.getenv("MCP_PAGE_CHARS", "1000"))
PAGE_NOTE = (f"Lists are paged: pass offset and limit (max 200). A page also stops at about {PAGE_CHARS} characters. "
             "The reply has count (all rows) and next_offset (null on the last page); call again with offset=next_offset for more. "
             "Raw sections show one layer: each nested structure is a see_section pointer to call next. Null fields are left out, and a field with the same value in every row of the page is given once in same_for_all.")


def chars(v: Any) -> int:
    return len(json.dumps(v, default=jdefault, ensure_ascii=False))


def compact(v: Any) -> Any:
    if isinstance(v, dict):
        return {k: compact(x) for k, x in v.items() if x is not None}
    if isinstance(v, list):
        return [compact(x) for x in v]
    return v


def leaf(v: Any) -> bool:
    items = v.values() if isinstance(v, dict) else v if isinstance(v, list) else ()
    return not any(isinstance(x, (dict, list)) for x in items)


def pointer(v: Any, path: str) -> dict:
    return {"see_section": path, **({"rows": len(v)} if isinstance(v, list) else {}), "chars": chars(v)}


def split(v: Any, path: Optional[str]) -> Any:
    """Show one layer of v: scalars and leaf values inline, each nested structure as a pointer to its section path."""
    if path is None or leaf(v):
        return v
    if isinstance(v, dict):
        return {k: x if not isinstance(x, (dict, list)) or leaf(x) else pointer(x, f"{path}.{k}") for k, x in v.items()}
    return [x if not isinstance(x, (dict, list)) or leaf(x) else split(x, f"{path}.{n}") for n, x in enumerate(v)]


def page(name: str, rows: list, offset: int = 0, limit: int = 50, path: Optional[str] = None) -> dict:
    offset, limit = max(0, int(offset)), max(1, min(int(limit), 200))
    items, used = [], 0
    for i, row in enumerate(rows[offset:offset + limit]):
        row = split(compact(row), f"{path}.{offset + i}" if path else None)
        size = chars(row)
        if items and used + size > PAGE_CHARS:
            break
        items.append(row)
        used += size
    end = offset + len(items)
    same = {}
    if len(items) > 1 and all(isinstance(r, dict) for r in items):
        for k, v in items[0].items():
            if not isinstance(v, (dict, list)) and all(k in r and r[k] == v for r in items[1:]):
                same[k] = v
        items = [{k: x for k, x in r.items() if k not in same} for r in items]
    return {name: items, **({"same_for_all": same} if same else {}), "count": len(rows), "offset": offset,
            "next_offset": end if end < len(rows) else None}


def at_path(doc: Any, path: str) -> Any:
    for key in path.split("."):
        if isinstance(doc, list) and key.isdigit() and int(key) < len(doc):
            doc = doc[int(key)]
        elif isinstance(doc, dict) and key in doc:
            doc = doc[key]
        else:
            raise KeyError(path)
    return doc


def sections(doc: Any, prefix: str = "", depth: int = 0) -> dict:
    out = {}
    if isinstance(doc, dict):
        for k, v in doc.items():
            path = f"{prefix}{k}"
            size = len(json.dumps(v, default=str))
            out[path] = {"chars": size, **({"rows": len(v)} if isinstance(v, list) else {})}
            if isinstance(v, dict) and size > 4000 and depth < 2:
                out.update(sections(v, path + ".", depth + 1))
    return out


CvePart = Literal["summary", "scores", "weaknesses", "kev", "references", "raw_nvd", "raw_cve5"]


@mcp.tool(annotations=READ, description="One kind of data about one CVE; `part` chooses which. "
          "summary: title, description, dates, main CVSS score and vector, SSVC, KEV flag and dates, ransomware use, latest EPSS, public exploit count, CWE IDs. "
          "scores: every CVSS score (all versions and sources) and every SSVC decision. "
          "weaknesses: the CWEs with their descriptions. "
          "kev: the full CISA KEV entry (required action, vendor, product, notes). "
          "references: every reference URL with its tags. "
          "raw_nvd / raw_cve5: the raw NVD or CVE v5 record, one section per call. Without section: the list of sections with their sizes (a table of contents, not a search index). With section (a dotted path from the index, for example configurations, descriptions, containers.cna.credits, containers.adp): that section only. "
          "Use raw parts only when no other part or tool has the data, for example the NVD configuration tree (AND/OR, running-on platforms), non-English descriptions, credits, or ADP notes. "
          "For exploits use get_exploits, for EPSS history get_epss_history, for fixed versions get_fixed_versions.  "
          f"{PAGE_NOTE} Notes: No row = CVE not in the database (NOT_FOUND).  [cve-mcp | read]")
def get_cve(cve_id: str, part: CvePart, section: Optional[str] = None, offset: int = 0, limit: int = 50) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cve = fetch_one(cur, "SELECT cve_id, assigner, state, nvd_status, title, description, date_reserved, published_at, last_modified_at FROM vuln.cve WHERE cve_id=%s", (cve_id,))
            if not cve:
                return err("NOT_FOUND", f"CVE not found: {cve_id}")
            if part == "summary":
                data = {**cve, **(fetch_one(cur, "SELECT * FROM vuln.v_cve_enriched WHERE cve_id=%s", (cve_id,)) or {})}
            elif part == "scores":
                data = {
                    "cvss": fetch_all(cur, "SELECT cvss_version, source, score_type, vector, base_score, severity, exploitability_score, impact_score, attack_vector, attack_complexity, attack_requirements, privileges_required, user_interaction, scope, confidentiality_impact, integrity_impact, availability_impact, exploit_maturity FROM vuln.cve_cvss WHERE cve_id=%s ORDER BY CASE cvss_version WHEN '4.0' THEN 1 WHEN '3.1' THEN 2 WHEN '3.0' THEN 3 ELSE 4 END, (score_type='Primary') DESC", (cve_id,)),
                    "ssvc": fetch_all(cur, "SELECT source, exploitation, automatable, technical_impact, ssvc_version, assessed_at FROM vuln.cve_ssvc WHERE cve_id=%s", (cve_id,)),
                }
            elif part == "weaknesses":
                data = {"weaknesses": fetch_all(cur, "SELECT cwe_label, cwe_id, source, weakness_type, description FROM vuln.cve_weakness WHERE cve_id=%s", (cve_id,))}
            elif part == "kev":
                data = {"in_kev": False}
                if kev := fetch_one(cur, "SELECT * FROM vuln.kev WHERE cve_id=%s", (cve_id,)):
                    data = {"in_kev": True, **kev}
            elif part == "references":
                rows = fetch_all(cur, "SELECT url, name, source, tags FROM vuln.cve_reference WHERE cve_id=%s ORDER BY url", (cve_id,))
                data = page("references", rows, offset, limit)
            elif part in ("raw_nvd", "raw_cve5"):
                doc = fetch_one(cur, f"SELECT {part} FROM vuln.cve WHERE cve_id=%s", (cve_id,))[part] or {}
                if not section:
                    data = {"sections": sections(doc)}
                else:
                    try:
                        value = at_path(doc, section)
                    except KeyError:
                        return err("BAD_ARGUMENT", f"Unknown section: {section}", {"sections": list(sections(doc))})
                    data = {"section": section, **(page("rows", value, offset, limit, path=section) if isinstance(value, list) else {"value": split(compact(value), section)})}
            else:
                return err("BAD_ARGUMENT", f"Unknown part: {part}")
            return ok({"cve_id": cve_id, "part": part, **data})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Dated events for a CVE: reserved, published, advisories, exploits, KEV added and due, first finding.  [cve-mcp | read]")
def get_cve_timeline(cve_id: str) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cve = fetch_one(cur, "SELECT cve_id, date_reserved, published_at, last_modified_at FROM vuln.cve WHERE cve_id=%s", (cve_id,))
            if not cve:
                return err("NOT_FOUND", f"CVE not found: {cve_id}")
            events = fetch_all(cur, "SELECT event_at, event, source FROM vuln.cve_timeline WHERE cve_id=%s ORDER BY event_at", (cve_id,))
            kev = fetch_one(cur, "SELECT date_added, due_date FROM vuln.kev WHERE cve_id=%s", (cve_id,))
            first_finding = fetch_one(cur, "SELECT min(first_seen_at) AS first_seen_at FROM app.exposure_finding WHERE cve_id=%s", (cve_id,))
            derived = []
            if cve.get("date_reserved"):
                derived.append({"event_at": cve["date_reserved"], "event": "Reserved", "source": "cve"})
            if cve.get("published_at"):
                derived.append({"event_at": cve["published_at"], "event": "Published", "source": "cve"})
            if kev and kev.get("date_added"):
                derived.append({"event_at": kev["date_added"], "event": "Added to KEV", "source": "kev"})
            if kev and kev.get("due_date"):
                derived.append({"event_at": kev["due_date"], "event": "KEV due date", "source": "kev"})
            if first_finding and first_finding.get("first_seen_at"):
                derived.append({"event_at": first_finding["first_seen_at"], "event": "First finding in inventory", "source": "app"})
            return ok({"cve_id": cve_id, "timeline": events, "derived": derived, "core_dates": cve})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Security advisories (OSV, GitHub, Red Hat, ...) for a CVE. Without advisory_id: the list of advisories (ID, source, summary, severity, dates). With advisory_id: that one advisory with its affected packages and version ranges. " + PAGE_NOTE + "  [cve-mcp | read]")
def list_advisories(cve_id: str, advisory_id: Optional[str] = None, offset: int = 0, limit: int = 50) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            advisories = fetch_all(cur, """
                SELECT a.advisory_id, a.source, a.summary, a.severity, a.cvss_vector, a.cwe_ids,
                       a.github_reviewed, a.published_at, a.modified_at, a.withdrawn_at
                FROM vuln.advisory a
                JOIN vuln.advisory_alias aa ON aa.advisory_id = a.advisory_id
                WHERE aa.alias = %s AND (%s::text IS NULL OR a.advisory_id = %s)
                ORDER BY a.published_at DESC NULLS LAST, a.advisory_id
            """, (cve_id, advisory_id, advisory_id))
            if advisory_id is None:
                return ok({"cve_id": cve_id, **page("advisories", advisories, offset, limit)})
            if not advisories:
                return err("NOT_FOUND", f"Advisory {advisory_id} not found for {cve_id}")
            ids = [a["advisory_id"] for a in advisories]
            affected = []
            ranges = []
            if ids:
                affected = fetch_all(cur, "SELECT affected_id, advisory_id, ecosystem, package_name, purl, versions FROM vuln.advisory_affected WHERE advisory_id = ANY(%s)", (ids,))
                aff_ids = [x["affected_id"] for x in affected]
                if aff_ids:
                    ranges = fetch_all(cur, "SELECT range_id, affected_id, range_type, repo, introduced, fixed, last_affected FROM vuln.advisory_range WHERE affected_id = ANY(%s)", (aff_ids,))
            by_adv = {}
            for a in advisories:
                by_adv[a["advisory_id"]] = {**a, "affected": []}
            aff_map = {}
            for af in affected:
                af2 = {**af, "ranges": []}
                aff_map[af["affected_id"]] = af2
                if af["advisory_id"] in by_adv:
                    by_adv[af["advisory_id"]]["affected"].append(af2)
            for r in ranges:
                if r["affected_id"] in aff_map:
                    aff_map[r["affected_id"]]["ranges"].append(r)
            return ok({"cve_id": cve_id, "advisories": list(by_adv.values()), "count": len(advisories)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


FixSource = Literal["inventory", "advisory", "cve5", "nvd_cpe"]


@mcp.tool(annotations=READ, description="Fixed versions of a CVE from one source. inventory: the matched findings in this inventory, with the fix for each asset (use this first). advisory: OSV/GitHub/Red Hat version ranges. cve5: CVE v5 vendor data. nvd_cpe: NVD CPE ranges (can be hundreds of rows; pass product). " + PAGE_NOTE + "  [cve-mcp | read]")
def get_fixed_versions(cve_id: str, source: FixSource, product: Optional[str] = None, offset: int = 0, limit: int = 50) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            sources = []
            if source == "nvd_cpe":
                cpe_rows = fetch_all(cur, """
                SELECT 'nvd_cpe' AS source, vendor, product, version, version_start_incl, version_start_excl,
                       version_end_incl, version_end_excl, criteria
                FROM vuln.cve_cpe_match
                WHERE cve_id=%s AND vulnerable=true
                ORDER BY vendor, product, criteria
            """, (cve_id,))
                for r in cpe_rows:
                    if product and (product.lower() not in (r.get("product") or "").lower()):
                        continue
                    fixed = r.get("version_end_excl") or (("<= " + r["version_end_incl"]) if r.get("version_end_incl") else None)
                    sources.append({**r, "fixed": fixed})
            if source == "cve5":
                affected = fetch_all(cur, "SELECT source, vendor, product, package_name, versions FROM vuln.cve_affected WHERE cve_id=%s", (cve_id,))
                for a in affected:
                    if product and (product.lower() not in ((a.get("product") or "") + " " + (a.get("package_name") or "")).lower()):
                        continue
                    for v in (a.get("versions") or []):
                        if isinstance(v, dict) and (v.get("lessThan") or v.get("lessThanOrEqual")):
                            sources.append({"source": f"cve5_{a.get('source')}", "vendor": a.get("vendor"), "product": a.get("product") or a.get("package_name"), "fixed": v.get("lessThan") or v.get("lessThanOrEqual"), "version_entry": v})
            if source == "advisory":
                adv = fetch_all(cur, """
                SELECT ad.source AS advisory_source, ad.advisory_id, aa2.ecosystem, aa2.package_name, ar.fixed, ar.last_affected, ar.introduced, ar.range_type
                FROM vuln.advisory_alias al
                JOIN vuln.advisory ad ON ad.advisory_id = al.advisory_id
                JOIN vuln.advisory_affected aa2 ON aa2.advisory_id = ad.advisory_id
                JOIN vuln.advisory_range ar ON ar.affected_id = aa2.affected_id
                WHERE al.alias=%s AND ar.fixed IS NOT NULL
            """, (cve_id,))
                for r in adv:
                    if product and (product.lower() not in (r.get("package_name") or "").lower()):
                        continue
                    sources.append({"source": f"advisory_{r.get('advisory_source')}", **r})
            if source == "inventory":
                findings = fetch_all(cur, "SELECT finding_id, asset_id, install_id, component_id, matched_version, evidence, status FROM app.exposure_finding WHERE cve_id=%s", (cve_id,))
                for f in findings:
                    sources.append({"source": "inventory_finding", **f})
            return ok({"cve_id": cve_id, "source": source, **page("fixed_versions", sources, offset, limit)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Public exploits for a CVE (Exploit-DB).  [cve-mcp | read]")
def get_exploits(cve_id: str) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, "SELECT source, exploit_id, cve_id, title, url, exploit_type, platform, verified, published FROM vuln.exploit_ref WHERE cve_id=%s ORDER BY published DESC NULLS LAST", (cve_id,))
            return ok({"cve_id": cve_id, "exploits": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="EPSS score trend for a CVE over the last N days.  [cve-mcp | read]")
def get_epss_history(cve_id: str, days: int = 90) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, """
                SELECT cve_id, score_date, epss, percentile, model_version
                FROM vuln.epss_score
                WHERE cve_id=%s AND score_date >= (CURRENT_DATE - %s::int)
                ORDER BY score_date DESC
            """, (cve_id, int(days)))
            if not rows:
                latest = fetch_one(cur, "SELECT cve_id, score_date, epss, percentile, model_version FROM vuln.epss_latest WHERE cve_id=%s", (cve_id,))
                rows = [latest] if latest else []
            return ok({"cve_id": cve_id, "history": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Find CVEs by text, CWE, KEV, EPSS, CVSS, publish date or affected product.  Notes: Always pass at least one filter: with none it scans every CVE.  [cve-mcp | read]")
def search_cves(text: Optional[str] = None, cwe: Optional[str] = None, in_kev: Optional[bool] = None,
                min_epss: Optional[str] = None, min_cvss: Optional[str] = None,
                published_from: Optional[str] = None, published_to: Optional[str] = None,
                product: Optional[str] = None, limit: int = 50) -> str:
    try:
        filters = [text, cwe, in_kev, min_epss, min_cvss, published_from, published_to, product]
        if all(f is None for f in filters):
            return err("INVALID_INPUT", "Always pass at least one filter: with none it scans every CVE.")
        where = []
        params = []
        joins = ""
        if text:
            where.append("to_tsvector('english', coalesce(c.description,'') || ' ' || coalesce(c.title,'')) @@ plainto_tsquery('english', %s)")
            params.append(text)
        if cwe:
            joins += " JOIN vuln.cve_weakness cwf ON cwf.cve_id = c.cve_id "
            where.append("(cwf.cwe_label = %s OR cwf.cwe_id::text = %s)")
            cw = cwe.upper().replace('CWE-', '')
            params.extend([cwe.upper() if cwe.upper().startswith('CWE-') else f"CWE-{cwe}", cw])
        if in_kev is True:
            joins += " JOIN vuln.kev kf ON kf.cve_id = c.cve_id "
        elif in_kev is False:
            where.append("NOT EXISTS (SELECT 1 FROM vuln.kev kx WHERE kx.cve_id=c.cve_id)")
        if min_epss is not None:
            joins += " LEFT JOIN vuln.epss_latest ef ON ef.cve_id = c.cve_id "
            where.append("ef.epss >= %s")
            params.append(Decimal(str(min_epss)))
        if min_cvss is not None:
            where.append("EXISTS (SELECT 1 FROM vuln.cve_cvss cs WHERE cs.cve_id=c.cve_id AND cs.base_score >= %s)")
            params.append(Decimal(str(min_cvss)))
        if published_from:
            where.append("c.published_at >= %s::timestamptz")
            params.append(published_from)
        if published_to:
            where.append("c.published_at <= %s::timestamptz")
            params.append(published_to)
        if product:
            where.append("(EXISTS (SELECT 1 FROM vuln.cve_affected ca WHERE ca.cve_id=c.cve_id AND (ca.product ILIKE %s OR ca.vendor ILIKE %s OR ca.package_name ILIKE %s)) OR EXISTS (SELECT 1 FROM vuln.cve_cpe_match cm WHERE cm.cve_id=c.cve_id AND cm.product ILIKE %s))")
            like = f"%{product}%"
            params.extend([like, like, like, like])
        sql = f"""
            SELECT DISTINCT c.cve_id, c.title, c.state, c.published_at, c.last_modified_at,
                   v.base_score, v.severity, v.in_kev, v.epss, v.ssvc_exploitation
            FROM vuln.cve c
            {joins}
            LEFT JOIN vuln.v_cve_enriched v ON v.cve_id = c.cve_id
            WHERE {' AND '.join(where) if where else 'TRUE'}
            ORDER BY v.in_kev DESC NULLS LAST, v.base_score DESC NULLS LAST, c.published_at DESC NULLS LAST
            LIMIT %s
        """
        params.append(int(limit))
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, sql, params)
            return ok({"results": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="MITRE ATT&CK techniques for a CVE, of one mapping: direct (CTID mapping) or via_cwe_capec (CWE -> CAPEC -> ATT&CK; weaker, often many rows). Each row has a confidence label. " + PAGE_NOTE + "  Notes: For CVE-2024-23897 returns only the weak T1027 link via CAPEC-267, matching the agent report.  [cve-mcp | read]")
def get_attack_mapping(cve_id: str, mapping: Literal["direct", "via_cwe_capec"], offset: int = 0, limit: int = 50) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            direct, indirect = [], []
            if mapping == "direct":
                direct = fetch_all(cur, """
                SELECT cam.cve_id, cam.technique_id, cam.mapping_type, cam.capability_group, cam.comments,
                       t.name AS technique_name, 'direct_ctid' AS confidence
                FROM mitre.cve_attack_map cam
                LEFT JOIN mitre.attack_technique t ON t.technique_id = cam.technique_id
                WHERE cam.cve_id=%s
            """, (cve_id,))
            if mapping == "via_cwe_capec":
                indirect = fetch_all(cur, """
                    SELECT w.cve_id, w.cwe_id, cw.name AS cwe_name, cc.capec_id, cp.name AS capec_name,
                           ca.technique_id, t.name AS technique_name,
                           CASE WHEN w.weakness_type='Primary' THEN 'medium_via_cwe_capec' ELSE 'weak_via_cwe_capec' END AS confidence
                    FROM vuln.cve_weakness w
                    JOIN mitre.cwe cw ON cw.cwe_id = w.cwe_id
                    LEFT JOIN mitre.capec_cwe cc ON cc.cwe_id = w.cwe_id
                    LEFT JOIN mitre.capec cp ON cp.capec_id = cc.capec_id
                    LEFT JOIN mitre.capec_attack ca ON ca.capec_id = cc.capec_id
                    LEFT JOIN mitre.attack_technique t ON t.technique_id = ca.technique_id
                    WHERE w.cve_id=%s
                    ORDER BY w.cwe_id, cc.capec_id, ca.technique_id
                """, (cve_id,))
            return ok({"cve_id": cve_id, "mapping": mapping, **page("techniques", direct if mapping == "direct" else indirect, offset, limit)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="A CWE weakness: description, consequences, mitigations, detection, relationships.  [cve-mcp | read]")
def get_cwe(cwe_id: int) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cwe = fetch_one(cur, "SELECT * FROM mitre.cwe WHERE cwe_id=%s", (int(cwe_id),))
            if not cwe:
                return err("NOT_FOUND", f"CWE not found: {cwe_id}")
            rels = fetch_all(cur, "SELECT cwe_id, related_cwe_id, nature, view_id, ordinal FROM mitre.cwe_relationship WHERE cwe_id=%s", (int(cwe_id),))
            return ok({"cwe": cwe, "relationships": rels})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="A CAPEC attack pattern: how the attack works, prerequisites, mitigations, related CWEs and ATT&CK.  [cve-mcp | read]")
def get_capec(capec_id: int) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            capec = fetch_one(cur, "SELECT * FROM mitre.capec WHERE capec_id=%s", (int(capec_id),))
            if not capec:
                return err("NOT_FOUND", f"CAPEC not found: {capec_id}")
            cwes = fetch_all(cur, "SELECT capec_id, cwe_id FROM mitre.capec_cwe WHERE capec_id=%s", (int(capec_id),))
            attacks = fetch_all(cur, "SELECT capec_id, technique_id FROM mitre.capec_attack WHERE capec_id=%s", (int(capec_id),))
            return ok({"capec": capec, "cwes": cwes, "attack_techniques": attacks})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="An ATT&CK technique with its tactics and mitigations.  [cve-mcp | read]")
def get_attack_technique(technique_id: str) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            tech = fetch_one(cur, "SELECT * FROM mitre.attack_technique WHERE technique_id=%s", (technique_id,))
            if not tech:
                return err("NOT_FOUND", f"Technique not found: {technique_id}")
            tactics = fetch_all(cur, """
                SELECT tat.tactic_id, ta.name, ta.shortname, ta.description
                FROM mitre.attack_technique_tactic tat
                JOIN mitre.attack_tactic ta ON ta.tactic_id = tat.tactic_id
                WHERE tat.technique_id=%s
            """, (technique_id,))
            mitigations = fetch_all(cur, """
                SELECT atm.mitigation_id, am.name, am.description, atm.description AS application
                FROM mitre.attack_technique_mitigation atm
                JOIN mitre.attack_mitigation am ON am.mitigation_id = atm.mitigation_id
                WHERE atm.technique_id=%s
            """, (technique_id,))
            return ok({"technique": tech, "tactics": tactics, "mitigations": mitigations})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


MitigationKind = Literal["kev", "vendor", "cwe", "capec", "attack"]


@mcp.tool(annotations=READ, description="Defensive guidance for a CVE, of one kind. kev: the CISA KEV required action and due date. vendor: the vendor/CNA remediation text. cwe: the mitigations of its CWEs. capec: the related CAPEC patterns (ID, name, number of mitigations); call get_capec(capec_id) for the mitigation text of one pattern. attack: the ATT&CK mitigations on its attack chain. " + PAGE_NOTE + "  [cve-mcp | read]")
def get_mitigations(cve_id: str, kind: MitigationKind, offset: int = 0, limit: int = 50) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            if kind == "kev":
                data = fetch_one(cur, "SELECT required_action, due_date, notes FROM vuln.kev WHERE cve_id=%s", (cve_id,))
            elif kind == "vendor":
                data = fetch_all(cur, "SELECT remediation_id, kind, source, content, lang FROM vuln.cve_remediation WHERE cve_id=%s ORDER BY remediation_id", (cve_id,))
            elif kind == "attack":
                data = fetch_all(cur, "SELECT DISTINCT cwe_id, cwe_name, capec_id, capec_name, technique_id, technique_name, mitigation_id, mitigation_name FROM mitre.v_cve_attack_chain WHERE cve_id=%s ORDER BY 1, 3, 5, 7", (cve_id,))
            elif kind == "cwe":
                data = fetch_all(cur, """
                    SELECT DISTINCT cw.cwe_id, cw.name, cw.potential_mitigations
                    FROM vuln.cve_weakness w JOIN mitre.cwe cw ON cw.cwe_id=w.cwe_id WHERE w.cve_id=%s
                    ORDER BY cw.cwe_id
                """, (cve_id,))
            elif kind == "capec":
                data = fetch_all(cur, """
                    SELECT DISTINCT cp.capec_id, cp.name, COALESCE(jsonb_array_length(to_jsonb(cp.mitigations)), 0) AS mitigation_count
                    FROM vuln.cve_weakness w
                    JOIN mitre.capec_cwe cc ON cc.cwe_id=w.cwe_id
                    JOIN mitre.capec cp ON cp.capec_id=cc.capec_id
                    WHERE w.cve_id=%s
                    ORDER BY cp.capec_id
                """, (cve_id,))
            else:
                return err("BAD_ARGUMENT", f"Unknown kind: {kind}")
            if isinstance(data, list):
                return ok({"cve_id": cve_id, "kind": kind, **page("mitigations", data, offset, limit)})
            return ok({"cve_id": cve_id, "kind": kind, "mitigations": data})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Risk score (0-100) and priority of a CVE in this inventory, with the contribution of each factor.  Notes: No row = the CVE does not affect anything in the inventory.  [cve-mcp | read]")
def score_risk(cve_id: str) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            row = fetch_one(cur, "SELECT * FROM app.v_cve_risk WHERE cve_id=%s", (cve_id,))
            if not row:
                return err("NOT_FOUND", f"CVE not found in inventory risk view: {cve_id}")
            factors = {
                "cvss_base_score": row.get("base_score"),
                "in_kev": row.get("in_kev"),
                "epss": row.get("epss"),
                "epss_percentile": row.get("epss_percentile"),
                "public_exploits": row.get("public_exploits"),
                "ssvc_exploitation": row.get("ssvc_exploitation"),
                "ssvc_automatable": row.get("ssvc_automatable"),
                "ssvc_technical_impact": row.get("ssvc_technical_impact"),
                "affected_assets": row.get("affected_assets"),
                "prod_assets": row.get("prod_assets"),
                "internet_facing_prod_assets": row.get("internet_facing_prod_assets"),
                "max_criticality": row.get("max_criticality"),
                "in_prod": row.get("in_prod"),
            }
            return ok({"cve_id": cve_id, "risk_score": row.get("risk_score"), "priority": row.get("priority"), "factors": factors, "context": row})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Due date: priority SLA from first detection, CISA KEV due date, the effective (earliest) date, and any approved date.  Notes: SLA: P1 7 days, P2 30, P3 90, P4 180 (from 97_risk.sql).  [cve-mcp | read]")
def compute_due_date(cve_id: str) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        sla_days = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}
        with get_conn() as conn, conn.cursor() as cur:
            risk = fetch_one(cur, "SELECT priority FROM app.v_cve_risk WHERE cve_id=%s", (cve_id,))
            kev = fetch_one(cur, "SELECT due_date FROM vuln.kev WHERE cve_id=%s", (cve_id,))
            first = fetch_one(cur, "SELECT min(first_seen_at)::date AS first_seen FROM app.exposure_finding WHERE cve_id=%s", (cve_id,))
            approved = fetch_one(cur, "SELECT due_date, approval_status FROM app.assessment a JOIN app.exposure_finding f ON f.finding_id=a.finding_id WHERE f.cve_id=%s ORDER BY a.created_at DESC LIMIT 1", (cve_id,))
            priority = (risk or {}).get("priority")
            sla = sla_days.get(priority) if priority else None
            first_seen = (first or {}).get("first_seen")
            sla_due = (first_seen + __import__('datetime').timedelta(days=sla)) if (first_seen and sla) else None
            kev_due = (kev or {}).get("due_date")
            candidates = [d for d in [sla_due, kev_due] if d]
            effective = min(candidates) if candidates else None
            return ok({
                "cve_id": cve_id, "priority": priority, "sla_days": sla,
                "first_seen": first_seen, "sla_due_date": sla_due,
                "kev_due_date": kev_due, "effective_due_date": effective,
                "approved_due_date": (approved or {}).get("due_date"),
                "approval_status": (approved or {}).get("approval_status"),
            })
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Facts for a CVE + remediation option and the active governance rules; code evaluates each rule (BLOCK / NEEDS_EVIDENCE / NEEDS_APPROVAL / pass).  Notes: Returns nothing until governance rules are seeded (open item). Rule conditions are evaluated in code, never by the LLM.  [cve-mcp | read]")
def check_policy(cve_id: str, option: Decision) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rules = fetch_all(cur, "SELECT rule_id, name, description, condition, effect, active FROM app.governance_rule WHERE active=true")
            enriched = fetch_one(cur, "SELECT * FROM vuln.v_cve_enriched WHERE cve_id=%s", (cve_id,))
            exposure = fetch_all(cur, "SELECT * FROM app.v_exposure_priority WHERE cve_id=%s", (cve_id,))
            facts = {
                "cve_id": cve_id,
                "option": option,
                "in_kev": (enriched or {}).get("in_kev"),
                "epss": (enriched or {}).get("epss"),
                "base_score": (enriched or {}).get("base_score"),
                "severity": (enriched or {}).get("severity"),
                "ssvc_exploitation": (enriched or {}).get("ssvc_exploitation"),
                "internet_facing_any": any(e.get("internet_facing") for e in exposure),
                "max_criticality": max([e.get("business_criticality") or 0 for e in exposure], default=None),
                "environments": list({e.get("environment") for e in exposure if e.get("environment")}),
                "compliance_scopes": sorted({s for e in exposure for s in (e.get("compliance_scope") or [])}),
            }
            evaluations = []
            for r in rules:
                cond = r.get("condition") or {}
                # generic condition evaluation: all key/value pairs in condition must match facts (subset match)
                matched = True
                for k, v in (cond.items() if isinstance(cond, dict) else []):
                    fv = facts.get(k)
                    if isinstance(v, list):
                        if isinstance(fv, list):
                            matched = matched and any(x in fv for x in v)
                        else:
                            matched = matched and fv in v
                    elif isinstance(v, bool):
                        matched = matched and bool(fv) == v
                    else:
                        matched = matched and fv == v
                outcome = "pass"
                if matched:
                    effect = (r.get("effect") or "").lower()
                    if "block" in effect:
                        outcome = "BLOCK"
                    elif "need" in effect and "evidence" in effect:
                        outcome = "NEEDS_EVIDENCE"
                    elif "need" in effect and "approv" in effect:
                        outcome = "NEEDS_APPROVAL"
                    else:
                        outcome = effect or "triggered"
                evaluations.append({"rule_id": r.get("rule_id"), "name": r.get("name"), "effect": r.get("effect"), "matched": matched, "outcome": outcome})
            return ok({"cve_id": cve_id, "option": option, "facts": facts, "rules": evaluations, "rules_count": len(rules)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="End-of-life status of a product version (products with release data: Kafka, Tomcat, Keycloak, Prometheus, RabbitMQ, StarRocks).  Notes: Release data lives in the generator schema (invgen). For database products add endoflife.date data later.  [cve-mcp | read]")
def eol_status(product: str, version: str) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            # resolve the product name: invgen uses slugs like 'tomcat',
            # callers often pass 'Apache Tomcat'
            resolved = fetch_one(
                cur,
                "SELECT product FROM invgen.product_release WHERE lower(product)=lower(%s) LIMIT 1",
                (product,),
            )
            if resolved:
                resolved = resolved["product"]
            else:
                row = fetch_one(cur, """
                    SELECT product FROM invgen.product_release
                    WHERE replace(lower(product),' ','-')=replace(lower(%s),' ','-')
                       OR lower(%s) LIKE '%%' || lower(product) || '%%'
                    ORDER BY length(product) DESC
                    LIMIT 1
                """, (product, product))
                resolved = row["product"] if row else None
            if not resolved:
                return ok({"product": product, "version": version, "matches": [], "exact": False,
                           "note": "No release data for this product (known: apache-kafka, tomcat, keycloak, prometheus, rabbitmq, starrocks)."})
            rows = fetch_all(cur, """
                SELECT product, cycle, version, release_date, eol_date, is_eol
                FROM invgen.product_release
                WHERE product=%s AND (version=%s OR cycle=%s OR version ILIKE %s)
                ORDER BY release_date DESC NULLS LAST
            """, (resolved, version, version, f"%{version}%"))
            if rows:
                return ok({"product": product, "matched_product": resolved, "version": version, "matches": rows, "exact": True})
            rows = fetch_all(cur, "SELECT product, cycle, version, release_date, eol_date, is_eol FROM invgen.product_release WHERE product=%s ORDER BY release_date DESC NULLS LAST LIMIT 20", (resolved,))
            return ok({"product": product, "matched_product": resolved, "version": version, "matches": rows, "exact": False, "note": "No exact version match; showing releases for product."})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


# --- write tools ---

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False), description="Store a draft decision for a finding (pending approval) together with its deliberation run.  Notes: Write credential. Returns the payload hash that the human approves.  [cve-mcp | write]")
def create_assessment_draft(finding_id: int, decision: Decision, priority: str, risk_score: float, lens_scores: str,
                            fix_target: str, rationale: str, due_date: str, specialists: str, models: str, rounds: int) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            f = fetch_one(cur, "SELECT finding_id FROM app.exposure_finding WHERE finding_id=%s", (int(finding_id),))
            if not f:
                return err("NOT_FOUND", f"Finding not found: {finding_id}")
            # parse json-ish string inputs
            def parse_jsonish(v):
                if isinstance(v, (dict, list)):
                    return v
                try:
                    return json.loads(v)
                except Exception:
                    return v
            ls = parse_jsonish(lens_scores)
            sp = parse_jsonish(specialists)
            md = parse_jsonish(models)
            cur.execute("INSERT INTO app.deliberation_run (run_id, finding_id, specialists, models, rounds, status, started_at) VALUES (gen_random_uuid(), %s, %s::text[], %s::jsonb, %s, 'decided', now()) RETURNING run_id, finding_id",
                        (int(finding_id), sp if isinstance(sp, list) else [str(sp)], json.dumps(md) if not isinstance(md, str) else md, int(rounds)))
            run = cur.fetchone()
            run_id = str(run["run_id"])
            payload = {
                "run_id": run_id, "finding_id": int(finding_id), "decision": decision,
                "priority": priority, "risk_score": float(risk_score), "lens_scores": ls,
                "fix_target": fix_target, "rationale": rationale, "due_date": due_date,
            }
            payload_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, default=jdefault).encode()).hexdigest()
            cur.execute("""
                INSERT INTO app.assessment (run_id, finding_id, decision, priority, risk_score, lens_scores, fix_target, rationale, due_date, approval_status)
                VALUES (%s::uuid, %s, %s, %s, %s, %s::jsonb, %s, %s, %s::date, 'pending')
                RETURNING assessment_id, run_id, finding_id, decision, priority, approval_status, created_at
            """, (run_id, int(finding_id), decision, priority, float(risk_score), json.dumps(ls) if not isinstance(ls, str) else ls, fix_target, rationale, due_date if due_date else None))
            assessment = cur.fetchone()
            conn.commit()
            return ok({"assessment": assessment, "run": run, "payload_hash": payload_hash})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False), description="Approve or reject a draft at the Human Gate. Only succeeds if the record still hashes to the approved payload hash.  Notes: No row returned = APPROVAL_MISMATCH (record changed after approval) or already decided.  [cve-mcp | write]")
def record_assessment(assessment_id: int, status: str, approved_by: str, payload_hash: str, approval_token: Optional[str] = None) -> str:
    try:
        if status not in ("approved", "rejected"):
            return err("INVALID_INPUT", "status must be 'approved' or 'rejected'")
        with get_conn() as conn, conn.cursor() as cur:
            row = fetch_one(cur, "SELECT assessment_id, run_id, finding_id, decision, priority, risk_score, lens_scores, fix_target, rationale, due_date, approval_status FROM app.assessment WHERE assessment_id=%s", (int(assessment_id),))
            if not row:
                return err("NOT_FOUND", f"Assessment not found: {assessment_id}")
            if row.get("approval_status") != "pending":
                return err("APPROVAL_MISMATCH", "Assessment already decided", {"current_status": row.get("approval_status")})
            payload = {
                "run_id": str(row["run_id"]), "finding_id": int(row["finding_id"]), "decision": row["decision"],
                "priority": row["priority"], "risk_score": float(row["risk_score"]) if row.get("risk_score") is not None else None,
                "lens_scores": row.get("lens_scores"), "fix_target": row.get("fix_target"),
                "rationale": row.get("rationale"), "due_date": row.get("due_date").isoformat() if row.get("due_date") else None,
            }
            current_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, default=jdefault).encode()).hexdigest()
            if current_hash != payload_hash:
                return err("APPROVAL_MISMATCH", "Record changed after approval (payload hash mismatch)", {"expected": payload_hash, "current": current_hash})
            cur.execute("""
                UPDATE app.assessment SET approval_status=%s, approved_by=%s, approved_at=now()
                WHERE assessment_id=%s AND approval_status='pending'
                RETURNING assessment_id, approval_status, approved_by, approved_at
            """, (status, approved_by, int(assessment_id)))
            updated = cur.fetchone()
            if not updated:
                return err("APPROVAL_MISMATCH", "Assessment could not be updated (may be already decided)")
            conn.commit()
            return ok(updated)
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
