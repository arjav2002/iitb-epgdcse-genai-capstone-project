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
from typing import Any, Optional

import psycopg
from psycopg.rows import dict_row
from mcp.server.fastmcp import FastMCP
from typing import Annotated
from pydantic import Field
from mcp.types import ToolAnnotations

# --- config ---
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = int(os.getenv("DB_PORT", "1465"))
DB_NAME = os.getenv("DB_NAME", "cve_datastore")
DB_USER = os.getenv("DB_USER", "readonly")
DB_PASS = os.getenv("DB_PASS", "readonly")
MCP_HOST = os.getenv("MCP_HOST", "0.0.0.0")
MCP_PORT = int(os.getenv("MCP_PORT", "8001"))

mcp = FastMCP("cve-intel-cve", host=MCP_HOST, port=MCP_PORT, streamable_http_path="/mcp")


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


# --- output shaping (summary vs full) ---

def _trunc(s, n=300):
    if not s:
        return s
    s = str(s)
    return s if len(s) <= n else s[:n].rstrip() + "…"


def _prune(d):
    return {k: v for k, v in d.items() if v is not None and v != [] and v != ""}


def _cvss_line(rows):
    if not rows:
        return "no CVSS scores"
    best = max(rows, key=lambda r: (r.get("base_score") or 0))
    return (f"{len(rows)} score(s); max {best.get('base_score')} {best.get('severity')} "
            f"({best.get('source')} v{best.get('cvss_version')})")


def _exploit_line(rows):
    if not rows:
        return "no public exploits"
    srcs = sorted({r.get("source") for r in rows if r.get("source")})
    pubs = [r.get("published") for r in rows if r.get("published")]
    tail = f"; latest {max(pubs)}" if pubs else ""
    return f"{len(rows)} public exploit(s) ({', '.join(srcs)}){tail}"


def _ssvc_compact(rows):
    if not rows:
        return None
    r = rows[0]
    return _prune({"exploitation": r.get("exploitation"), "automatable": r.get("automatable"),
                   "technical_impact": r.get("technical_impact")})


# --- read tools ---

@mcp.tool(description="Everything known about one CVE: description, dates, CVSS, CWEs, KEV, EPSS, SSVC, exploits, references.  Notes: default detail='summary' returns a lean record (trimmed description, 1-line CVSS + 1-line exploits, top-3 CWEs, reference count); detail='full' returns every field. No row = NOT_FOUND.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_cve(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")], detail: Annotated[str, Field(description="'summary' (default, lean) or 'full' (every field)")] = "summary") -> str:
    """Return full CVE record with scores, weaknesses, KEV, EPSS, SSVC, exploits, references."""
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cve = fetch_one(cur, "SELECT * FROM vuln.cve WHERE cve_id=%s", (cve_id,))
            if not cve:
                return err("NOT_FOUND", f"CVE not found: {cve_id}")
            cvss = fetch_all(cur, "SELECT cvss_version, source, score_type, vector, base_score, severity, exploitability_score, impact_score, attack_vector, attack_complexity, attack_requirements, privileges_required, user_interaction, scope, confidentiality_impact, integrity_impact, availability_impact, exploit_maturity FROM vuln.cve_cvss WHERE cve_id=%s ORDER BY CASE cvss_version WHEN '4.0' THEN 1 WHEN '3.1' THEN 2 WHEN '3.0' THEN 3 ELSE 4 END, (score_type='Primary') DESC", (cve_id,))
            weaknesses = fetch_all(cur, "SELECT cwe_label, cwe_id, source, weakness_type, description FROM vuln.cve_weakness WHERE cve_id=%s", (cve_id,))
            kev = fetch_one(cur, "SELECT * FROM vuln.kev WHERE cve_id=%s", (cve_id,))
            epss = fetch_one(cur, "SELECT cve_id, score_date, epss, percentile, model_version FROM vuln.epss_latest WHERE cve_id=%s", (cve_id,))
            ssvc = fetch_all(cur, "SELECT source, exploitation, automatable, technical_impact, ssvc_version, assessed_at FROM vuln.cve_ssvc WHERE cve_id=%s", (cve_id,))
            exploits = fetch_all(cur, "SELECT source, exploit_id, title, url, exploit_type, platform, verified, published FROM vuln.exploit_ref WHERE cve_id=%s ORDER BY published DESC NULLS LAST", (cve_id,))
            refs = fetch_all(cur, "SELECT url, name, source, tags FROM vuln.cve_reference WHERE cve_id=%s ORDER BY url", (cve_id,))
            enriched = fetch_one(cur, "SELECT * FROM vuln.v_cve_enriched WHERE cve_id=%s", (cve_id,))
            full = {
                "cve": cve, "cvss": cvss, "weaknesses": weaknesses, "kev": kev,
                "epss": epss, "ssvc": ssvc, "exploits": exploits, "references": refs,
                "enriched": enriched,
            }
            if detail == "full":
                return ok(full)
            primary = cvss[0] if cvss else {}
            return ok(_prune({
                "cve_id": cve.get("cve_id"),
                "title": cve.get("title"),
                "description": _trunc(cve.get("description"), 300),
                "published_at": cve.get("published_at"),
                "base_score": primary.get("base_score"),
                "severity": primary.get("severity"),
                "cvss_summary": _cvss_line(cvss),
                "in_kev": bool(kev),
                "kev_due_date": kev.get("due_date") if kev else None,
                "known_ransomware_use": kev.get("known_ransomware_use") if kev else None,
                "epss": epss.get("epss") if epss else None,
                "epss_percentile": epss.get("percentile") if epss else None,
                "ssvc": _ssvc_compact(ssvc),
                "cwes": [w.get("cwe_label") for w in weaknesses][:3],
                "cwe_count": len(weaknesses),
                "exploits_summary": _exploit_line(exploits),
                "reference_count": len(refs),
            }))
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Dated events for a CVE: reserved, published, advisories, exploits, KEV added and due, first finding.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_cve_timeline(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")]) -> str:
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


@mcp.tool(description="Security advisories (OSV, GitHub, Red Hat, ...) for a CVE with affected packages and version ranges.  Notes: default detail='summary' returns one row per advisory (id, source, severity, 120-char summary, published, first fixed version, affected_count); detail='full' nests every affected package and range.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def list_advisories(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")], limit: Annotated[int, Field(description="Maximum number of rows to return")] = 200, detail: Annotated[str, Field(description="'summary' (default, one row per advisory) or 'full' (every affected package and range)")] = "summary") -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            advisories = fetch_all(cur, """
                SELECT a.advisory_id, a.source, a.summary, a.severity, a.cvss_vector, a.cwe_ids,
                       a.github_reviewed, a.published_at, a.modified_at, a.withdrawn_at
                FROM vuln.advisory a
                JOIN vuln.advisory_alias aa ON aa.advisory_id = a.advisory_id
                WHERE aa.alias = %s
                ORDER BY a.published_at DESC NULLS LAST
                LIMIT %s
            """, (cve_id, int(limit)))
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
            full_adv = list(by_adv.values())
            if detail == "full":
                return ok({"cve_id": cve_id, "advisories": full_adv, "count": len(advisories)})
            out = []
            for a in full_adv:
                fixed = None
                for af in a.get("affected", []):
                    for r in af.get("ranges", []):
                        if r.get("fixed"):
                            fixed = r["fixed"]
                            break
                    if fixed:
                        break
                out.append(_prune({
                    "advisory_id": a.get("advisory_id"), "source": a.get("source"),
                    "severity": a.get("severity"), "summary": _trunc(a.get("summary"), 120),
                    "published_at": a.get("published_at"), "fixed": fixed,
                    "affected_count": len(a.get("affected", [])),
                    "withdrawn": bool(a.get("withdrawn_at")),
                }))
            return ok({"cve_id": cve_id, "advisories": out, "count": len(advisories)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Fixed versions from every source (NVD CPE ranges, CVE v5 vendor data, OSV/GitHub/Red Hat advisories, matched findings).  Notes: default detail='summary' collapses to distinct (product, fixed) with a sources list; detail='full' returns every source row. The fix for a given asset is the \"inventory_finding\" row (from the match).  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_fixed_versions(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")], product: Annotated[Optional[str], Field(description="Product name filter (CPE product, ILIKE match)")] = None, detail: Annotated[str, Field(description="'summary' (default, collapsed per product+fixed) or 'full' (every source row)")] = "summary") -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            sources = []
            # NVD CPE ranges
            cpe_rows = fetch_all(cur, """
                SELECT 'nvd_cpe' AS source, vendor, product, version, version_start_incl, version_start_excl,
                       version_end_incl, version_end_excl, criteria
                FROM vuln.cve_cpe_match
                WHERE cve_id=%s AND vulnerable=true
            """, (cve_id,))
            for r in cpe_rows:
                if product and (product.lower() not in (r.get("product") or "").lower()):
                    continue
                fixed = r.get("version_end_excl") or (("<= " + r["version_end_incl"]) if r.get("version_end_incl") else None)
                sources.append({**r, "fixed": fixed})
            # CVE v5 affected
            affected = fetch_all(cur, "SELECT source, vendor, product, package_name, versions FROM vuln.cve_affected WHERE cve_id=%s", (cve_id,))
            for a in affected:
                if product and (product.lower() not in ((a.get("product") or "") + " " + (a.get("package_name") or "")).lower()):
                    continue
                for v in (a.get("versions") or []):
                    if isinstance(v, dict) and (v.get("lessThan") or v.get("lessThanOrEqual")):
                        sources.append({"source": f"cve5_{a.get('source')}", "vendor": a.get("vendor"), "product": a.get("product") or a.get("package_name"), "fixed": v.get("lessThan") or v.get("lessThanOrEqual"), "version_entry": v})
            # Advisories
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
            # Matched findings
            findings = fetch_all(cur, "SELECT finding_id, asset_id, install_id, component_id, matched_version, evidence, status FROM app.exposure_finding WHERE cve_id=%s", (cve_id,))
            for f in findings:
                sources.append({"source": "inventory_finding", **f})
            if detail == "full":
                return ok({"cve_id": cve_id, "fixed_versions": sources, "count": len(sources)})
            groups = {}
            for s in sources:
                prod = s.get("product") or s.get("package_name") or s.get("component_id") or "?"
                fixed = s.get("fixed") or s.get("last_affected")
                key = (str(prod), str(fixed))
                g = groups.setdefault(key, {"product": prod, "fixed": fixed, "sources": set()})
                if s.get("source"):
                    g["sources"].add(s["source"])
            out = [{"product": g["product"], "fixed": g["fixed"],
                    "sources": sorted(g["sources"]), "source_count": len(g["sources"])}
                   for g in groups.values()]
            return ok({"cve_id": cve_id, "fixed_versions": out, "count": len(out), "row_count": len(sources)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Public exploits for a CVE (Exploit-DB).  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_exploits(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")]) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, "SELECT source, exploit_id, cve_id, title, url, exploit_type, platform, verified, published FROM vuln.exploit_ref WHERE cve_id=%s ORDER BY published DESC NULLS LAST", (cve_id,))
            return ok({"cve_id": cve_id, "exploits": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="EPSS score trend for a CVE over the last N days.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_epss_history(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")], days: Annotated[int, Field(description="Number of days of history to return")] = 90) -> str:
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


@mcp.tool(description="Find CVEs by text, CWE, KEV, EPSS, CVSS, publish date or affected product.  Notes: Always pass at least one filter: with none it scans every CVE.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def search_cves(text: Annotated[Optional[str], Field(description="Free-text search across CVE ID and description")] = None, cwe: Annotated[Optional[str], Field(description="CWE identifier filter (e.g. CWE-22)")] = None, in_kev: Annotated[Optional[bool], Field(description="Only CVEs in CISA KEV when true")] = None,
                min_epss: Annotated[Optional[str], Field(description="Minimum EPSS probability 0..1 (e.g. 0.5)")] = None, min_cvss: Annotated[Optional[str], Field(description="Minimum CVSS base score 0..10 (e.g. 7.0)")] = None,
                published_from: Annotated[Optional[str], Field(description="Earliest CVE publish date, YYYY-MM-DD")] = None, published_to: Annotated[Optional[str], Field(description="Latest CVE publish date, YYYY-MM-DD")] = None,
                product: Annotated[Optional[str], Field(description="Product name filter (CPE product, ILIKE match)")] = None, limit: Annotated[int, Field(description="Maximum number of rows to return")] = 50) -> str:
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


@mcp.tool(description="MITRE ATT&CK techniques for a CVE: direct (CTID), via CWE -> CAPEC, and via CAPEC parents, each with a confidence label.  Notes: For CVE-2024-23897 returns only the weak T1027 link via CAPEC-267, matching the agent report.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_attack_mapping(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")], include_indirect: Annotated[bool, Field(description="Include indirect ATT&CK mappings via CWE/CAPEC when true")] = True) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            direct = fetch_all(cur, """
                SELECT cam.cve_id, cam.technique_id, cam.mapping_type, cam.capability_group, cam.comments,
                       t.name AS technique_name, 'direct_ctid' AS confidence
                FROM mitre.cve_attack_map cam
                LEFT JOIN mitre.attack_technique t ON t.technique_id = cam.technique_id
                WHERE cam.cve_id=%s
            """, (cve_id,))
            indirect = []
            if include_indirect:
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
                """, (cve_id,))
            return ok({"cve_id": cve_id, "direct": direct, "indirect": indirect})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="A CWE weakness: description, consequences, mitigations, detection, relationships.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_cwe(cwe_id: Annotated[int, Field(description="CWE numeric ID (e.g. 79 for CWE-79)")]) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cwe = fetch_one(cur, "SELECT * FROM mitre.cwe WHERE cwe_id=%s", (int(cwe_id),))
            if not cwe:
                return err("NOT_FOUND", f"CWE not found: {cwe_id}")
            rels = fetch_all(cur, "SELECT cwe_id, related_cwe_id, nature, view_id, ordinal FROM mitre.cwe_relationship WHERE cwe_id=%s", (int(cwe_id),))
            return ok({"cwe": cwe, "relationships": rels})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="A CAPEC attack pattern: how the attack works, prerequisites, mitigations, related CWEs and ATT&CK.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_capec(capec_id: Annotated[int, Field(description="CAPEC numeric ID")]) -> str:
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


@mcp.tool(description="An ATT&CK technique with its tactics and mitigations.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_attack_technique(technique_id: Annotated[str, Field(description="ATT&CK technique ID (e.g. T1059)")]) -> str:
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


@mcp.tool(description="All defensive guidance for a CVE in one list: KEV required action, vendor/CNA remediation, CWE, CAPEC and ATT&CK mitigations.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_mitigations(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")]) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            kev = fetch_one(cur, "SELECT required_action, due_date, notes FROM vuln.kev WHERE cve_id=%s", (cve_id,))
            remediation = fetch_all(cur, "SELECT remediation_id, kind, source, content, lang FROM vuln.cve_remediation WHERE cve_id=%s", (cve_id,))
            chain = fetch_all(cur, "SELECT DISTINCT cwe_id, cwe_name, capec_id, capec_name, technique_id, technique_name, mitigation_id, mitigation_name FROM mitre.v_cve_attack_chain WHERE cve_id=%s", (cve_id,))
            # CWE/CAPEC textual mitigations
            cwe_mit = fetch_all(cur, """
                SELECT DISTINCT cw.cwe_id, cw.name, cw.potential_mitigations
                FROM vuln.cve_weakness w JOIN mitre.cwe cw ON cw.cwe_id=w.cwe_id WHERE w.cve_id=%s
            """, (cve_id,))
            capec_mit = fetch_all(cur, """
                SELECT DISTINCT cp.capec_id, cp.name, cp.mitigations
                FROM vuln.cve_weakness w
                JOIN mitre.capec_cwe cc ON cc.cwe_id=w.cwe_id
                JOIN mitre.capec cp ON cp.capec_id=cc.capec_id
                WHERE w.cve_id=%s
            """, (cve_id,))
            return ok({
                "cve_id": cve_id,
                "kev_required_action": kev,
                "vendor_cna_remediation": remediation,
                "cwe_mitigations": cwe_mit,
                "capec_mitigations": capec_mit,
                "attack_chain_mitigations": chain,
            })
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Risk score (0-100) and priority of a CVE in this inventory, with the contribution of each factor.  Notes: No row = the CVE does not affect anything in the inventory.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def score_risk(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")]) -> str:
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


@mcp.tool(description="Due date: priority SLA from first detection, CISA KEV due date, the effective (earliest) date, and any approved date.  Notes: SLA: P1 7 days, P2 30, P3 90, P4 180 (from 97_risk.sql).  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def compute_due_date(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")]) -> str:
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


@mcp.tool(description="Facts for a CVE + remediation option and the active governance rules; code evaluates each rule (BLOCK / NEEDS_EVIDENCE / NEEDS_APPROVAL / pass).  Notes: Returns nothing until governance rules are seeded (open item). Rule conditions are evaluated in code, never by the LLM.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def check_policy(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")], option: Annotated[str, Field(description="Remediation option identifier to evaluate against policy")]) -> str:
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


@mcp.tool(description="End-of-life status of a product version (products with release data: Kafka, Tomcat, Keycloak, Prometheus, RabbitMQ, StarRocks).  Notes: Release data lives in the generator schema (invgen). For database products add endoflife.date data later.  [cve-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def eol_status(product: Annotated[str, Field(description="Product with release data: Kafka, Tomcat, Keycloak, Prometheus, RabbitMQ or StarRocks")], version: Annotated[str, Field(description="Product version string (e.g. 8.0.30)")]) -> str:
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

@mcp.tool(description="Store a draft decision for a finding (pending approval) together with its deliberation run.  Notes: Write credential. Returns the payload hash that the human approves.  [cve-mcp | write]", annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
def create_assessment_draft(finding_id: Annotated[int, Field(description="exposure_finding ID the draft decision is for")], decision: Annotated[str, Field(description="Proposed decision for the finding (e.g. patch, mitigate, accept)")], priority: Annotated[str, Field(description="Assigned remediation priority (e.g. P1, P2, P3)")], risk_score: Annotated[float, Field(description="Computed risk score, 0..100")], lens_scores: Annotated[str, Field(description="Per-lens scores as JSON")],
                            fix_target: Annotated[str, Field(description="Target fixed version or remediation target")], rationale: Annotated[str, Field(description="Free-text justification for the decision")], due_date: Annotated[str, Field(description="Remediation due date, YYYY-MM-DD")], specialists: Annotated[str, Field(description="Specialist agents consulted (comma-separated or JSON)")], models: Annotated[str, Field(description="Models used in deliberation (comma-separated or JSON)")], rounds: Annotated[int, Field(description="Number of deliberation rounds")]) -> str:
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


@mcp.tool(description="Approve or reject a draft at the Human Gate. Only succeeds if the record still hashes to the approved payload hash.  Notes: No row returned = APPROVAL_MISMATCH (record changed after approval) or already decided.  [cve-mcp | write]", annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
def record_assessment(assessment_id: Annotated[int, Field(description="Assessment ID returned by create_assessment_draft")], status: Annotated[str, Field(description="Approval decision at the Human Gate: 'approved' or 'rejected'")], approved_by: Annotated[str, Field(description="Username of the approver recording the decision")], payload_hash: Annotated[str, Field(description="Hash of the approved payload; must match the stored draft")], approval_token: Annotated[Optional[str], Field(description="Optional HMAC approval token when token enforcement is on")] = None) -> str:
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


@mcp.tool(description="Record a lesson learned from an approved assessment.  Notes: Only for approved assessments.  [cve-mcp | write]", annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
def record_lesson(assessment_id: Annotated[int, Field(description="Assessment ID returned by create_assessment_draft")], summary: Annotated[str, Field(description="Short summary of the lesson learned")], outcome: Annotated[str, Field(description="Outcome of the assessment (e.g. success, partial, failed)")], tags: Annotated[str, Field(description="Comma-separated tags for the lesson")]) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            a = fetch_one(cur, "SELECT assessment_id, approval_status FROM app.assessment WHERE assessment_id=%s", (int(assessment_id),))
            if not a:
                return err("NOT_FOUND", f"Assessment not found: {assessment_id}")
            if a.get("approval_status") != "approved":
                return err("INVALID_INPUT", "Only approved assessments can have lessons recorded", {"approval_status": a.get("approval_status")})
            try:
                tags_val = json.loads(tags)
                if isinstance(tags_val, list):
                    tag_arr = tags_val
                else:
                    tag_arr = [str(tags_val)]
            except Exception:
                tag_arr = [t.strip() for t in str(tags).split(',') if t.strip()]
            cur.execute("""
                INSERT INTO app.lesson (assessment_id, summary, outcome, tags)
                VALUES (%s, %s, %s, %s::text[])
                RETURNING lesson_id, assessment_id, summary, outcome, tags, created_at
            """, (int(assessment_id), summary, outcome, tag_arr))
            row = cur.fetchone()
            conn.commit()
            return ok(row)
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


if __name__ == "__main__":
    mcp.run(transport="streamable-http")