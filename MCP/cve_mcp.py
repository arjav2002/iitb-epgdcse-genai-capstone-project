#!/usr/bin/env python3
"""
cve-mcp service (split from cve-intel): CVE, threat intel, ATT&CK/CWE/CAPEC, scoring, policy, and assessment writes.
Port 8001, endpoint /mcp. Each read tool returns only the fields an agent needs; long lists and texts take offset.
"""
import json
import os
import hashlib
import traceback
from datetime import datetime, date, timedelta, timezone
from decimal import Decimal
from typing import Any, Literal, Optional

import psycopg
from psycopg.rows import dict_row
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from mcp_util import page, text_page, tidy

# --- config ---
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = int(os.getenv("DB_PORT", "1465"))
DB_NAME = os.getenv("DB_NAME", "cve_datastore")
DB_USER = os.getenv("DB_USER", "readonly")
DB_PASS = os.getenv("DB_PASS", "readonly")
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")  # no auth: set 0.0.0.0 only inside a private network
MCP_PORT = int(os.getenv("MCP_PORT", "8001"))

mcp = FastMCP("cve-intel", host=MCP_HOST, port=MCP_PORT, streamable_http_path="/mcp")

# MCP tool hints. The engine gives an agent only read-only tools, or tools that only add
# data and are safe to repeat; every other tool needs human approval.
READ = ToolAnnotations(readOnlyHint=True)

# The remediation decisions a draft can record. Governance rules match on these values.
Decision = Literal["patch", "mitigate", "defer", "accept_risk"]


def get_conn(write: bool = False):
    """A read-only session, unless `write`: only the write tools ask for writes. So a read
    tool cannot write, even if the database role has write grants."""
    return psycopg.connect(
        host=DB_HOST, port=DB_PORT, dbname=DB_NAME, user=DB_USER, password=DB_PASS,
        row_factory=dict_row, options="" if write else READ_ONLY,
    )


READ_ONLY = "-c default_transaction_read_only=on"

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

CvePart = Literal["summary", "scores", "weaknesses", "kev", "references", "raw_nvd", "raw_cve5"]


@mcp.tool(annotations=READ, description="Facts about one CVE. The default part, summary, is the overview: "
          "title, description, publish date, main CVSS score and vector, SSVC, KEV flag and dates, ransomware use, latest EPSS, public exploit count, CWE IDs. "
          "The other parts give the full detail behind one summary field. "
          "scores: every CVSS score (all versions and sources) and every SSVC decision. "
          "weaknesses: the names of the CWEs. "
          "kev: the CISA KEV entry (required action, vendor, product, notes). "
          "references: the reference URLs with their tags, 5 per call (offset for more). "
          "raw_nvd / raw_cve5: the raw NVD or CVE v5 record as JSON text, 800 characters per call; path starts at a part of it "
          "(for example path=configurations or path=containers.cna.credits), offset gives the next characters. "
          "Use raw parts only when no other part or tool has the data. "
          "For exploits use get_exploits, for EPSS history get_epss_history, for fixed versions get_fixed_versions.  "
          "Notes: No row = CVE not in the database (NOT_FOUND).  [cve-mcp | read]")
def get_cve(cve_id: str, part: CvePart = "summary", offset: int = 0, path: Optional[str] = None) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            if not fetch_one(cur, "SELECT 1 FROM vuln.cve WHERE cve_id=%s", (cve_id,)):
                return err("NOT_FOUND", f"CVE not found: {cve_id}")
            if part == "summary":
                data = fetch_one(cur, """
                    SELECT title, description, published_at::date AS published, base_score, severity, vector,
                           ssvc_exploitation, ssvc_automatable, ssvc_technical_impact, in_kev, kev_date_added, kev_due_date,
                           known_ransomware_use, epss, epss_percentile, public_exploits, cwes
                    FROM vuln.v_cve_enriched WHERE cve_id=%s""", (cve_id,))
            elif part == "scores":
                data = {
                    "cvss": fetch_all(cur, "SELECT cvss_version, source, score_type, vector, base_score, severity FROM vuln.cve_cvss WHERE cve_id=%s ORDER BY CASE cvss_version WHEN '4.0' THEN 1 WHEN '3.1' THEN 2 WHEN '3.0' THEN 3 ELSE 4 END, (score_type='Primary') DESC", (cve_id,)),
                    "ssvc": fetch_all(cur, "SELECT source, exploitation, automatable, technical_impact, assessed_at::date AS assessed FROM vuln.cve_ssvc WHERE cve_id=%s", (cve_id,)),
                }
            elif part == "weaknesses":
                data = {"weaknesses": fetch_all(cur, "SELECT w.cwe_label, cw.name, w.source, w.weakness_type FROM vuln.cve_weakness w LEFT JOIN mitre.cwe cw ON cw.cwe_id=w.cwe_id WHERE w.cve_id=%s ORDER BY w.cwe_id", (cve_id,))}
            elif part == "kev":
                kev = fetch_one(cur, "SELECT vendor_project, product, vulnerability_name, short_description, required_action, date_added, due_date, known_ransomware_use, notes, cwes FROM vuln.kev WHERE cve_id=%s", (cve_id,))
                data = {"in_kev": True, **kev} if kev else {"in_kev": False}
            elif part == "references":
                rows = fetch_all(cur, "SELECT url, array_remove(tags, 'x_transferred') AS tags FROM vuln.cve_reference WHERE cve_id=%s ORDER BY url", (cve_id,))
                items, more = page(rows, offset, 5)
                data = {"references": items, **more}
            elif part in ("raw_nvd", "raw_cve5"):
                record = fetch_one(cur, f"SELECT {part} FROM vuln.cve WHERE cve_id=%s", (cve_id,))[part] or {}
                for key in (path or "").split(".") if path else []:
                    record = record[int(key)] if isinstance(record, list) else record.get(key)
                text, more = text_page(json.dumps(record, ensure_ascii=False, default=jdefault), offset)
                data = {"json": text, **more}
            else:
                return err("BAD_ARGUMENT", f"Unknown part: {part}")
            return ok(data)
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Dated events for a CVE: reserved, published, KEV added and due, first finding in the inventory, and other recorded events.  [cve-mcp | read]")
def get_cve_timeline(cve_id: str) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cve = fetch_one(cur, "SELECT date_reserved::date AS reserved, published_at::date AS published FROM vuln.cve WHERE cve_id=%s", (cve_id,))
            if not cve:
                return err("NOT_FOUND", f"CVE not found: {cve_id}")
            kev = fetch_one(cur, "SELECT date_added, due_date FROM vuln.kev WHERE cve_id=%s", (cve_id,)) or {}
            first = fetch_one(cur, "SELECT min(first_seen_at)::date AS first_seen FROM app.exposure_finding WHERE cve_id=%s", (cve_id,)) or {}
            events = [(cve["reserved"], "Reserved"), (cve["published"], "Published"), (kev.get("date_added"), "Added to KEV"),
                      (kev.get("due_date"), "KEV due date"), (first.get("first_seen"), "First finding in inventory")]
            events += [(r["day"], r["event"]) for r in fetch_all(cur, "SELECT event_at::date AS day, event FROM vuln.cve_timeline WHERE cve_id=%s", (cve_id,))]
            seen = set()
            timeline = []
            for day, event in sorted((e for e in events if e[0]), key=lambda e: e[0]):
                if (day, event) not in seen:
                    seen.add((day, event))
                    timeline.append({"date": day, "event": event})
            return ok({"timeline": timeline})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Security advisories (OSV, GitHub, Red Hat, ...) for a CVE. Without advisory_id: the advisories (ID, source, summary, severity, publish date), 8 per call. With advisory_id: that advisory and its affected packages with version ranges, 5 packages per call. Use offset for more.  [cve-mcp | read]")
def list_advisories(cve_id: str, advisory_id: Optional[str] = None, offset: int = 0) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            advisories = fetch_all(cur, """
                SELECT a.advisory_id, a.source, a.summary, a.severity, a.published_at::date AS published, a.withdrawn_at::date AS withdrawn
                FROM vuln.advisory a
                JOIN vuln.advisory_alias aa ON aa.advisory_id = a.advisory_id
                WHERE aa.alias = %s AND (%s::text IS NULL OR a.advisory_id = %s)
                ORDER BY a.published_at DESC NULLS LAST, a.advisory_id
            """, (cve_id, advisory_id, advisory_id))
            if advisory_id is None:
                items, more = page(advisories, offset, 8)
                return ok({"advisories": items, **more})
            if not advisories:
                return err("NOT_FOUND", f"Advisory {advisory_id} not found for {cve_id}")
            affected = fetch_all(cur, """
                SELECT af.ecosystem, af.package_name,
                       COALESCE(json_agg(json_build_object('introduced', r.introduced, 'fixed', r.fixed, 'last_affected', r.last_affected))
                                FILTER (WHERE r.range_id IS NOT NULL), '[]') AS ranges
                FROM vuln.advisory_affected af
                LEFT JOIN vuln.advisory_range r ON r.affected_id = af.affected_id
                WHERE af.advisory_id = %s
                GROUP BY af.affected_id, af.ecosystem, af.package_name
                ORDER BY af.package_name
            """, (advisory_id,))
            items, more = page(affected, offset, 5)
            return ok({"advisory": advisories[0], "affected": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


FixSource = Literal["inventory", "advisory", "cve5", "nvd_cpe"]


@mcp.tool(annotations=READ, description="Fixed versions of a CVE from one source, 4 rows per call (offset for more). inventory: the matched findings in this inventory, with the installed and fixed version on each CI (use this first). advisory: OSV/GitHub/Red Hat version ranges. cve5: CVE v5 vendor data. nvd_cpe: NVD CPE ranges (can be hundreds of rows; pass product). product filters by product or package name.  [cve-mcp | read]")
def get_fixed_versions(cve_id: str, source: FixSource, product: Optional[str] = None, offset: int = 0) -> str:
    cve_id = normalize_cve(cve_id)
    like = f"%{product}%" if product else "%"
    try:
        with get_conn() as conn, conn.cursor() as cur:
            if source == "inventory":
                rows = fetch_all(cur, """
                    SELECT f.finding_id, a.ci_ref AS ci, a.name AS asset_name, f.evidence->>'package' AS package,
                           f.matched_version AS installed, f.evidence->>'fixed' AS fixed, f.evidence->>'advisory' AS advisory, f.status
                    FROM app.exposure_finding f JOIN env.asset a ON a.asset_id = f.asset_id
                    WHERE f.cve_id=%s AND COALESCE(f.evidence->>'package', '') ILIKE %s ORDER BY a.ci_ref""", (cve_id, like))
            elif source == "advisory":
                rows = fetch_all(cur, """
                    SELECT ad.advisory_id, af.ecosystem, af.package_name, ar.introduced, ar.fixed, ar.last_affected
                    FROM vuln.advisory_alias al
                    JOIN vuln.advisory ad ON ad.advisory_id = al.advisory_id
                    JOIN vuln.advisory_affected af ON af.advisory_id = ad.advisory_id
                    JOIN vuln.advisory_range ar ON ar.affected_id = af.affected_id
                    WHERE al.alias=%s AND ar.fixed IS NOT NULL AND af.package_name ILIKE %s
                    ORDER BY (ad.advisory_id LIKE 'GHSA-%%') DESC, af.package_name, ad.advisory_id""", (cve_id, like))
            elif source == "cve5":
                rows = [{"vendor": a["vendor"], "product": a["product"] or a["package_name"], "version": v}
                        for a in fetch_all(cur, "SELECT vendor, product, package_name, versions FROM vuln.cve_affected WHERE cve_id=%s AND COALESCE(product, '') || ' ' || COALESCE(package_name, '') ILIKE %s", (cve_id, like))
                        for v in (a["versions"] or [])]
            elif source == "nvd_cpe":
                rows = fetch_all(cur, """
                    SELECT vendor, product, version, version_start_incl, version_start_excl, version_end_incl, version_end_excl
                    FROM vuln.cve_cpe_match
                    WHERE cve_id=%s AND vulnerable=true AND product ILIKE %s
                    ORDER BY vendor, product, version_end_excl""", (cve_id, like))
            else:
                return err("BAD_ARGUMENT", f"Unknown source: {source}")
            items, more = page(rows, offset, 4)
            return ok({"fixed_versions": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Public exploits for a CVE (Exploit-DB), 8 per call (offset for more).  [cve-mcp | read]")
def get_exploits(cve_id: str, offset: int = 0) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, "SELECT exploit_id, title, url, exploit_type, platform, verified, published FROM vuln.exploit_ref WHERE cve_id=%s ORDER BY published DESC NULLS LAST", (cve_id,))
            items, more = page(rows, offset, 8)
            return ok({"exploits": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="EPSS score trend for a CVE over the last N days, newest first, 30 scores per call (offset for more).  [cve-mcp | read]")
def get_epss_history(cve_id: str, days: int = 90, offset: int = 0) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, "SELECT score_date, epss, percentile FROM vuln.epss_score WHERE cve_id=%s AND score_date >= (CURRENT_DATE - %s::int) ORDER BY score_date DESC", (cve_id, int(days)))
            if not rows:
                latest = fetch_one(cur, "SELECT score_date, epss, percentile FROM vuln.epss_latest WHERE cve_id=%s", (cve_id,))
                rows = [latest] if latest else []
            items, more = page(rows, offset, 30)
            return ok({"history": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Find CVEs by text, CWE, KEV, EPSS, CVSS, publish date or affected product, KEV and highest score first, 4 per call (offset for more).  Notes: Always pass at least one filter: with none it scans every CVE.  [cve-mcp | read]")
def search_cves(text: Optional[str] = None, cwe: Optional[str] = None, in_kev: Optional[bool] = None,
                min_epss: Optional[str] = None, min_cvss: Optional[str] = None,
                published_from: Optional[str] = None, published_to: Optional[str] = None,
                product: Optional[str] = None, offset: int = 0) -> str:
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
            SELECT DISTINCT c.cve_id, COALESCE(c.title, left(c.description, 120)) AS title, c.published_at::date AS published,
                   v.base_score, v.severity, v.in_kev, v.epss
            FROM vuln.cve c
            {joins}
            LEFT JOIN vuln.v_cve_enriched v ON v.cve_id = c.cve_id
            WHERE {' AND '.join(where) if where else 'TRUE'}
            ORDER BY v.in_kev DESC NULLS LAST, v.base_score DESC NULLS LAST, published DESC NULLS LAST, c.cve_id
            LIMIT 5 OFFSET %s
        """
        params.append(max(0, int(offset)))
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, sql, params)
            return ok({"results": rows[:4], "next_offset": int(offset) + 4 if len(rows) > 4 else None})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="MITRE ATT&CK techniques for a CVE, of one mapping: direct (CTID mapping, with the mapping comment; 2 per call) or via_cwe_capec (CWE -> CAPEC -> ATT&CK; weaker, often many rows; 8 per call). Use offset for more.  Notes: For CVE-2024-23897 returns only the weak T1027 link via CAPEC-267, matching the agent report.  [cve-mcp | read]")
def get_attack_mapping(cve_id: str, mapping: Literal["direct", "via_cwe_capec"], offset: int = 0) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            if mapping == "direct":
                rows = fetch_all(cur, """
                    SELECT cam.technique_id, t.name AS technique_name, cam.mapping_type, cam.comments
                    FROM mitre.cve_attack_map cam
                    LEFT JOIN mitre.attack_technique t ON t.technique_id = cam.technique_id
                    WHERE cam.cve_id=%s ORDER BY cam.technique_id""", (cve_id,))
                items, more = page([{**r, "comments": tidy(r["comments"])} for r in rows], offset, 2)
            else:
                rows = fetch_all(cur, """
                    SELECT DISTINCT w.cwe_id, cc.capec_id, ca.technique_id, t.name AS technique_name,
                           CASE WHEN w.weakness_type='Primary' THEN 'medium' ELSE 'weak' END AS confidence
                    FROM vuln.cve_weakness w
                    JOIN mitre.capec_cwe cc ON cc.cwe_id = w.cwe_id
                    JOIN mitre.capec_attack ca ON ca.capec_id = cc.capec_id
                    LEFT JOIN mitre.attack_technique t ON t.technique_id = ca.technique_id
                    WHERE w.cve_id=%s
                    ORDER BY ca.technique_id, w.cwe_id, cc.capec_id""", (cve_id,))
                items, more = page(rows, offset, 8)
            return ok({"techniques": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


CwePart = Literal["overview", "consequences", "mitigations", "detection", "relationships"]


@mcp.tool(annotations=READ, description="One kind of data about a CWE weakness; `part` chooses which. overview: name, abstraction, status, description, likelihood of exploit. consequences, mitigations, detection: 3 entries per call. relationships: related CWEs, 20 per call. Use offset for more.  [cve-mcp | read]")
def get_cwe(cwe_id: int, part: CwePart = "overview", offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cwe = fetch_one(cur, "SELECT name, abstraction, status, description, extended_description, likelihood_of_exploit, common_consequences, potential_mitigations, detection_methods FROM mitre.cwe WHERE cwe_id=%s", (int(cwe_id),))
            if not cwe:
                return err("NOT_FOUND", f"CWE not found: {cwe_id}")
            if part == "overview":
                return ok({k: tidy(cwe[k]) for k in ("name", "abstraction", "status", "description", "extended_description", "likelihood_of_exploit")})
            if part == "relationships":
                rows = fetch_all(cur, "SELECT DISTINCT related_cwe_id, nature FROM mitre.cwe_relationship WHERE cwe_id=%s ORDER BY nature, related_cwe_id", (int(cwe_id),))
                items, more = page(rows, offset, 20)
                return ok({"relationships": items, **more})
            column = {"consequences": "common_consequences", "mitigations": "potential_mitigations", "detection": "detection_methods"}.get(part)
            if not column:
                return err("BAD_ARGUMENT", f"Unknown part: {part}")
            items, more = page(cwe[column] or [], offset, 3)
            return ok({part: [tidy(x) for x in items], **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


CapecPart = Literal["overview", "consequences", "mitigations", "related"]


@mcp.tool(annotations=READ, description="One kind of data about a CAPEC attack pattern; `part` chooses which. overview: name, abstraction, description, likelihood, severity, prerequisites. consequences: 5 per call. mitigations: 10 per call. related: its CWE IDs and ATT&CK technique IDs. Use offset for more.  [cve-mcp | read]")
def get_capec(capec_id: int, part: CapecPart = "overview", offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            capec = fetch_one(cur, "SELECT name, abstraction, status, description, likelihood_of_attack, typical_severity, prerequisites, consequences, mitigations FROM mitre.capec WHERE capec_id=%s", (int(capec_id),))
            if not capec:
                return err("NOT_FOUND", f"CAPEC not found: {capec_id}")
            if part == "overview":
                return ok({k: capec[k] for k in ("name", "abstraction", "status", "description", "likelihood_of_attack", "typical_severity", "prerequisites")})
            if part == "related":
                cwes = [r["cwe_id"] for r in fetch_all(cur, "SELECT cwe_id FROM mitre.capec_cwe WHERE capec_id=%s ORDER BY cwe_id", (int(capec_id),))]
                techniques = [r["technique_id"] for r in fetch_all(cur, "SELECT technique_id FROM mitre.capec_attack WHERE capec_id=%s ORDER BY technique_id", (int(capec_id),))]
                return ok({"cwe_ids": cwes, "technique_ids": techniques})
            if part not in ("consequences", "mitigations"):
                return err("BAD_ARGUMENT", f"Unknown part: {part}")
            items, more = page(capec[part] or [], offset, 5 if part == "consequences" else 10)
            return ok({part: items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="An ATT&CK technique; `part` chooses which data. overview: name, tactics, platforms, URL and the description, 800 characters per call. mitigations: the mitigations with how each applies to this technique, 3 per call. Use offset for more.  [cve-mcp | read]")
def get_attack_technique(technique_id: str, part: Literal["overview", "mitigations"] = "overview", offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            tech = fetch_one(cur, "SELECT name, description, platforms, url FROM mitre.attack_technique WHERE technique_id=%s", (technique_id,))
            if not tech:
                return err("NOT_FOUND", f"Technique not found: {technique_id}")
            if part == "mitigations":
                rows = fetch_all(cur, """
                    SELECT atm.mitigation_id, am.name, atm.description AS application
                    FROM mitre.attack_technique_mitigation atm
                    JOIN mitre.attack_mitigation am ON am.mitigation_id = atm.mitigation_id
                    WHERE atm.technique_id=%s ORDER BY atm.mitigation_id""", (technique_id,))
                items, more = page([{**r, "application": tidy(r["application"])} for r in rows], offset, 3)
                return ok({"mitigations": items, **more})
            tactics = [r["name"] for r in fetch_all(cur, "SELECT ta.name FROM mitre.attack_technique_tactic tat JOIN mitre.attack_tactic ta ON ta.tactic_id = tat.tactic_id WHERE tat.technique_id=%s", (technique_id,))]
            text, more = text_page(tidy(tech["description"]), offset)
            if offset:
                return ok({"description": text, **more})
            return ok({"name": tech["name"], "tactics": tactics, "platforms": tech["platforms"], "url": tech["url"], "description": text, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


MitigationKind = Literal["kev", "vendor", "cwe", "capec", "attack"]


@mcp.tool(annotations=READ, description="Defensive guidance for a CVE, of one kind. kev: the CISA KEV required action and due date. vendor: the vendor/CNA remediation text (3 per call). cwe: the mitigations of its CWEs (2 per call). capec: the related CAPEC patterns with their number of mitigations (10 per call); call get_capec(capec_id, part=mitigations) for the text. attack: the ATT&CK mitigations on its attack chain, with the technique each one counters (8 per call). Use offset for more.  [cve-mcp | read]")
def get_mitigations(cve_id: str, kind: MitigationKind, offset: int = 0) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            if kind == "kev":
                return ok(fetch_one(cur, "SELECT required_action, due_date, notes FROM vuln.kev WHERE cve_id=%s", (cve_id,)))
            if kind == "vendor":
                rows, size = fetch_all(cur, "SELECT kind, source, content FROM vuln.cve_remediation WHERE cve_id=%s ORDER BY remediation_id", (cve_id,)), 3
                rows = [{**r, "content": tidy(r["content"])} for r in rows]
            elif kind == "cwe":
                rows, size = fetch_all(cur, """
                    SELECT cw.cwe_id, m.value AS mitigation
                    FROM (SELECT DISTINCT cwe_id FROM vuln.cve_weakness WHERE cve_id=%s) w
                    JOIN mitre.cwe cw ON cw.cwe_id=w.cwe_id
                    CROSS JOIN LATERAL jsonb_array_elements_text(cw.potential_mitigations) m
                    ORDER BY cw.cwe_id""", (cve_id,)), 2
                rows = [{**r, "mitigation": tidy(r["mitigation"])} for r in rows]
            elif kind == "capec":
                rows, size = fetch_all(cur, """
                    SELECT DISTINCT cp.capec_id, cp.name, COALESCE(cardinality(cp.mitigations), 0) AS mitigations
                    FROM vuln.cve_weakness w
                    JOIN mitre.capec_cwe cc ON cc.cwe_id=w.cwe_id
                    JOIN mitre.capec cp ON cp.capec_id=cc.capec_id
                    WHERE w.cve_id=%s ORDER BY cp.capec_id""", (cve_id,)), 10
            elif kind == "attack":
                rows, size = fetch_all(cur, "SELECT DISTINCT mitigation_id, mitigation_name, technique_id FROM mitre.v_cve_attack_chain WHERE cve_id=%s AND mitigation_id IS NOT NULL ORDER BY 1, 3", (cve_id,)), 8
            else:
                return err("BAD_ARGUMENT", f"Unknown kind: {kind}")
            items, more = page(rows, offset, size)
            return ok({"mitigations": items, **more})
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
            factors = {k: row.get(k) for k in ("base_score", "in_kev", "epss", "epss_percentile", "public_exploits", "ssvc_exploitation",
                                               "ssvc_automatable", "ssvc_technical_impact", "affected_assets", "prod_assets",
                                               "internet_facing_prod_assets", "max_criticality", "in_prod")}
            context = {k: row.get(k) for k in ("products", "installed_versions", "fixed_versions", "business_services", "owner_teams", "example_assets")}
            return ok({"risk_score": row.get("risk_score"), "priority": row.get("priority"), "factors": factors, "context": context})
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
            sla_due = (first_seen + timedelta(days=sla)) if (first_seen and sla) else None
            kev_due = (kev or {}).get("due_date")
            candidates = [d for d in [sla_due, kev_due] if d]
            today = date.today()
            effective = min(candidates) if candidates else None
            return ok({
                "today": today,
                "priority": priority, "sla_days": sla, "first_seen": first_seen, "sla_due_date": sla_due,
                "kev_due_date": kev_due, "effective_due_date": effective,
                "days_overdue": max((today - effective).days, 0) if effective else None,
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
            rules = fetch_all(cur, "SELECT rule_id, name, condition, effect FROM app.governance_rule WHERE active=true")
            enriched = fetch_one(cur, "SELECT in_kev, epss, base_score, severity, ssvc_exploitation FROM vuln.v_cve_enriched WHERE cve_id=%s", (cve_id,))
            if not enriched:
                # fail closed: with no facts, no rule can match, and every option would pass
                return err("NOT_FOUND", f"No facts for {cve_id}: the rules cannot be checked")
            exposure = fetch_all(cur, "SELECT internet_facing, business_criticality, environment, compliance_scope FROM app.v_exposure_priority WHERE cve_id=%s", (cve_id,))
            facts = {
                **enriched,
                "internet_facing_any": any(e.get("internet_facing") for e in exposure),
                "max_criticality": max([e.get("business_criticality") or 0 for e in exposure], default=None),
                "environments": sorted({e.get("environment") for e in exposure if e.get("environment")}),
                "compliance_scopes": sorted({s for e in exposure for s in (e.get("compliance_scope") or [])}),
            }
            known = {**facts, "cve_id": cve_id, "option": option}
            evaluations = []
            for r in rules:
                cond = r.get("condition") or {}
                unknown = sorted(k for k in (cond if isinstance(cond, dict) else {}) if k not in known)
                if unknown or not isinstance(cond, dict):
                    # fail closed: a rule on a fact that does not exist would never match
                    return err("INVALID_RULE", f"Rule {r.get('rule_id')} uses unknown facts", {"unknown": unknown})
                # generic condition evaluation: all key/value pairs in condition must match facts (subset match)
                matched = True
                for k, v in (cond.items() if isinstance(cond, dict) else []):
                    fv = known.get(k)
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
                evaluations.append({"rule_id": r.get("rule_id"), "name": r.get("name"), "effect": r.get("effect"), "outcome": outcome})
            return ok({"facts": facts, "rules": evaluations})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="End-of-life status of a product version (products with release data: Kafka, Tomcat, Keycloak, Prometheus, RabbitMQ, StarRocks). Without an exact match it gives the 10 newest releases of the product.  Notes: Release data lives in the generator schema (invgen). For database products add endoflife.date data later.  [cve-mcp | read]")
def eol_status(product: str, version: str) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            # resolve the product name: invgen uses slugs like 'tomcat',
            # callers often pass 'Apache Tomcat'
            row = fetch_one(cur, """
                SELECT product FROM invgen.product_release
                WHERE lower(product)=lower(%s) OR replace(lower(product),' ','-')=replace(lower(%s),' ','-')
                   OR lower(%s) LIKE '%%' || lower(product) || '%%'
                ORDER BY lower(product)=lower(%s) DESC, length(product) DESC
                LIMIT 1
            """, (product, product, product, product))
            if not row:
                return ok({"matches": [], "exact": False,
                           "note": "No release data for this product (known: apache-kafka, tomcat, keycloak, prometheus, rabbitmq, starrocks)."})
            resolved = row["product"]
            rows = fetch_all(cur, """
                SELECT cycle, version, release_date, eol_date, is_eol
                FROM invgen.product_release
                WHERE product=%s AND (version=%s OR cycle=%s OR version ILIKE %s)
                ORDER BY release_date DESC NULLS LAST LIMIT 10
            """, (resolved, version, version, f"%{version}%"))
            if rows:
                return ok({"matched_product": resolved, "matches": rows, "exact": True})
            rows = fetch_all(cur, "SELECT cycle, version, release_date, eol_date, is_eol FROM invgen.product_release WHERE product=%s ORDER BY release_date DESC NULLS LAST LIMIT 10", (resolved,))
            return ok({"matched_product": resolved, "matches": rows, "exact": False, "note": "No exact version match; showing the newest releases of the product."})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


# --- write tools ---

def payload_hash_of(payload: dict) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=jdefault).encode()).hexdigest()


def draft_content(decision, priority, risk_score, lens_scores, fix_target, rationale, due_date) -> dict:
    """The fields of a draft that the human approves, without its run."""
    return {
        "decision": decision, "priority": priority,
        "risk_score": float(risk_score) if risk_score is not None else None,
        "lens_scores": lens_scores, "fix_target": fix_target, "rationale": rationale, "due_date": due_date,
    }


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False), description="Store a draft decision for a finding (pending approval) together with its deliberation run.  Notes: Write credential. Returns the payload hash that the human approves. A repeat of a pending draft with the same content returns DUPLICATE with the first draft's assessment_id and payload_hash.  [cve-mcp | write]")
def create_assessment_draft(finding_id: int, decision: Decision, priority: str, risk_score: float, lens_scores: str,
                            fix_target: str, rationale: str, due_date: str, specialists: str, models: str, rounds: int) -> str:
    try:
        with get_conn(write=True) as conn, conn.cursor() as cur:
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
            if isinstance(md, str):
             md = [part.strip() for part in md.split(",") if part.strip()]
            # hash the due date as record_assessment reads it back: ISO date or None
            due = date.fromisoformat(due_date).isoformat() if due_date else None
            # One pending draft per content: a repeat from any client gets DUPLICATE and the
            # first draft's id and hash. The lock stops two calls from both missing the other.
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (int(finding_id),))
            content = draft_content(decision, priority, risk_score, ls, fix_target, rationale, due)
            for row in fetch_all(cur, """
                SELECT assessment_id, run_id, finding_id, decision, priority, risk_score, lens_scores,
                       fix_target, rationale, due_date
                FROM app.assessment WHERE finding_id=%s AND approval_status='pending'
            """, (int(finding_id),)):
                due_row = row["due_date"].isoformat() if row.get("due_date") else None
                if draft_content(row["decision"], row["priority"], row["risk_score"], row["lens_scores"],
                                 row["fix_target"], row["rationale"], due_row) == content:
                    payload = {"run_id": str(row["run_id"]), "finding_id": int(row["finding_id"]), **content}
                    return err("DUPLICATE", "A pending draft with the same content exists for this finding",
                               {"assessment_id": row["assessment_id"], "payload_hash": payload_hash_of(payload)})
            cur.execute("INSERT INTO app.deliberation_run (run_id, finding_id, specialists, models, rounds, status, started_at) VALUES (gen_random_uuid(), %s, %s::text[], %s::jsonb, %s, 'decided', now()) RETURNING run_id, finding_id",
                        (int(finding_id), sp if isinstance(sp, list) else [str(sp)], json.dumps(md), int(rounds)))

            run = cur.fetchone()
            run_id = str(run["run_id"])
            payload = {
                "run_id": run_id, "finding_id": int(finding_id), "decision": decision,
                "priority": priority, "risk_score": float(risk_score), "lens_scores": ls,
                "fix_target": fix_target, "rationale": rationale, "due_date": due,
            }
            payload_hash = payload_hash_of(payload)
            cur.execute("""
                INSERT INTO app.assessment (run_id, finding_id, decision, priority, risk_score, lens_scores, fix_target, rationale, due_date, approval_status)
                VALUES (%s::uuid, %s, %s, %s, %s, %s::jsonb, %s, %s, %s::date, 'pending')
                RETURNING assessment_id, run_id, finding_id, decision, priority, approval_status, created_at
            """, (run_id, int(finding_id), decision, priority, float(risk_score), json.dumps(ls) if not isinstance(ls, str) else ls, fix_target, rationale, due))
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
        with get_conn(write=True) as conn, conn.cursor() as cur:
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
            current_hash = payload_hash_of(payload)
            if current_hash != payload_hash:
                return err("APPROVAL_MISMATCH", "Record changed after approval (payload hash mismatch)")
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


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False), description="Record a lesson learned from an approved assessment.  Notes: Only for approved assessments. Tags are a JSON list or comma-separated text.  [cve-mcp | write]")
def record_lesson(assessment_id: int, summary: str, outcome: str, tags: str) -> str:
    try:
        with get_conn(write=True) as conn, conn.cursor() as cur:
            a = fetch_one(cur, "SELECT approval_status FROM app.assessment WHERE assessment_id=%s", (int(assessment_id),))
            if not a:
                return err("NOT_FOUND", f"Assessment not found: {assessment_id}")
            if a.get("approval_status") != "approved":
                return err("INVALID_INPUT", "Only approved assessments can have lessons recorded", {"approval_status": a.get("approval_status")})
            try:
                parsed = json.loads(tags)
                tag_arr = [str(t) for t in parsed] if isinstance(parsed, list) else [str(parsed)]
            except ValueError:
                tag_arr = [t.strip() for t in str(tags).split(",") if t.strip()]
            row = fetch_one(cur, """
                INSERT INTO app.lesson (assessment_id, summary, outcome, tags)
                VALUES (%s, %s, %s, %s::text[])
                RETURNING lesson_id, created_at::date AS created
            """, (int(assessment_id), summary, outcome, tag_arr))
            conn.commit()
            return ok(row)
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
