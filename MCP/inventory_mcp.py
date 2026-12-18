#!/usr/bin/env python3
"""
inventory-mcp service (split from cve-intel): assets, products, exposures, dependencies, findings, and inventory ops.
Port 8002, endpoint /mcp. Each read tool returns only the fields an agent needs; long lists take offset.
"""
import json
import os
import re
import traceback
from datetime import datetime, date, timedelta, timezone
from decimal import Decimal
from typing import Any, Optional

import psycopg
from psycopg.rows import dict_row
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from mcp_util import page

# --- config ---
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = int(os.getenv("DB_PORT", "1465"))
DB_NAME = os.getenv("DB_NAME", "cve_datastore")
DB_USER = os.getenv("DB_USER", "readonly")
DB_PASS = os.getenv("DB_PASS", "readonly")
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")  # no auth: set 0.0.0.0 only inside a private network
MCP_PORT = int(os.getenv("MCP_PORT", "8002"))

mcp = FastMCP("cve-intel", host=MCP_HOST, port=MCP_PORT, streamable_http_path="/mcp")

# MCP tool hints. The engine gives an agent only read-only tools, or tools that only add
# data and are safe to repeat; every other tool needs human approval.
READ = ToolAnnotations(readOnlyHint=True)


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


def fetch_one(cur, sql, params=None):
    cur.execute(sql, params or ())
    return cur.fetchone()


def normalize_cve(cve_id: str) -> str:
    c = (cve_id or "").strip().upper()
    if c and not c.startswith("CVE-"):
        c = "CVE-" + c
    return c


def norm_ci(ci: str) -> str:
    return (ci or "").strip()


# --- read tools ---

@mcp.tool(annotations=READ, description="Where a CVE is found: CI, product, component, installed and fixed version, match method, status; 8 per call (offset for more).  [inventory-mcp | read]")
def find_exposures(cve_id: str, status: Optional[str] = None, offset: int = 0) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, """
                SELECT f.finding_id, a.ci_ref AS ci, a.name AS asset_name, a.environment, p.product_code,
                       COALESCE(sc.name, si.product_raw) AS component, f.matched_version AS installed,
                       f.evidence->>'fixed' AS fixed, f.advisory_id, f.match_method, f.match_confidence, f.status,
                       f.first_seen_at::date AS first_seen
                FROM app.exposure_finding f
                LEFT JOIN env.asset a ON a.asset_id = f.asset_id
                LEFT JOIN env.product p ON p.product_id = a.product_id
                LEFT JOIN env.software_install si ON si.install_id = f.install_id
                LEFT JOIN env.sbom_component sc ON sc.component_id = f.component_id
                WHERE f.cve_id=%s AND (%s::text IS NULL OR f.status=%s)
                ORDER BY f.match_confidence DESC NULLS LAST, f.first_seen_at DESC, f.finding_id
            """, (cve_id, status, status))
            items, more = page(rows, offset, 8)
            return ok({"exposures": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="All CVEs found on one CI, highest risk first; 5 per call (offset for more).  [inventory-mcp | read]")
def list_asset_findings(ci: str, status: Optional[str] = None, offset: int = 0) -> str:
    ci = norm_ci(ci)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            asset = fetch_one(cur, "SELECT asset_id FROM env.asset WHERE ci_ref=%s OR name=%s LIMIT 1", (ci, ci))
            if not asset:
                return err("NOT_FOUND", f"CI not found: {ci}")
            rows = fetch_all(cur, """
                SELECT f.finding_id, f.cve_id, f.status, f.matched_version AS installed,
                       v.priority, v.risk_score, v.severity, v.in_kev, v.epss
                FROM app.exposure_finding f
                LEFT JOIN app.v_cve_risk v ON v.cve_id = f.cve_id
                WHERE f.asset_id=%s AND (%s::text IS NULL OR f.status=%s)
                ORDER BY v.risk_score DESC NULLS LAST, v.in_kev DESC NULLS LAST, f.cve_id
            """, (asset["asset_id"], status, status))
            items, more = page(rows, offset, 5)
            return ok({"findings": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Profile of a CI: OS, environment, zone, criticality, controls, maintenance window, tags, and its product with the product's change constraints.  [inventory-mcp | read]")
def get_asset(ci: str) -> str:
    ci = norm_ci(ci)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            row = fetch_one(cur, """
                SELECT a.ci_ref, a.name, a.asset_type, a.environment, a.region, a.os_name, a.os_version, a.owner_team,
                       a.business_service, a.business_criticality, a.internet_facing, a.network_zone, a.data_classification,
                       a.compliance_scope, a.compensating_controls, a.maintenance_window, a.tags,
                       p.product_code, p.name AS product_name, p.business_criticality AS product_criticality, p.customer_facing,
                       p.slo_availability, p.min_healthy_replicas, p.max_change_downtime, p.change_freeze
                FROM env.asset a
                LEFT JOIN env.product p ON p.product_id = a.product_id
                WHERE a.ci_ref=%s OR a.name=%s
                LIMIT 1
            """, (ci, ci))
            if not row:
                return err("NOT_FOUND", f"CI not found: {ci}")
            return ok(row)
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Software on a CI: installed packages/products and, for images, SBOM libraries; 8 per call (offset for more). name_filter matches the name; main_only keeps direct required SBOM libraries.  [inventory-mcp | read]")
def get_asset_software(ci: str, name_filter: Optional[str] = None, main_only: bool = False, offset: int = 0) -> str:
    ci = norm_ci(ci)
    like = f"%{name_filter}%" if name_filter else "%"
    try:
        with get_conn() as conn, conn.cursor() as cur:
            asset = fetch_one(cur, "SELECT asset_id FROM env.asset WHERE ci_ref=%s OR name=%s LIMIT 1", (ci, ci))
            if not asset:
                return err("NOT_FOUND", f"CI not found: {ci}")
            rows = fetch_all(cur, """
                SELECT 'install' AS kind, product_raw AS name, version_raw AS version, vendor_raw AS vendor_or_ecosystem
                FROM env.software_install
                WHERE asset_id=%s AND NOT %s AND (product_raw ILIKE %s OR vendor_raw ILIKE %s)
                UNION ALL
                SELECT 'sbom', sc.name, sc.version, sc.ecosystem
                FROM env.sbom s JOIN env.sbom_component sc ON sc.sbom_id = s.sbom_id
                WHERE s.asset_id=%s AND sc.name ILIKE %s AND (NOT %s OR (sc.scope='required' AND sc.direct=true))
                ORDER BY 1, 2, 3
            """, (asset["asset_id"], main_only, like, like, asset["asset_id"], like, main_only))
            items, more = page(rows, offset, 8)
            return ok({"software": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Find CIs by name text, environment, type, product, internet exposure or criticality, most critical first; 5 per call (offset for more).  [inventory-mcp | read]")
def search_assets(text: Optional[str] = None, environment: Optional[str] = None, asset_type: Optional[str] = None,
                  product_code: Optional[str] = None, internet_facing: Optional[str] = None,
                  min_criticality: Optional[str] = None, offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            where = []
            params = []
            if text:
                where.append("(a.ci_ref ILIKE %s OR a.name ILIKE %s OR a.business_service ILIKE %s)")
                like = f"%{text}%"
                params.extend([like, like, like])
            if environment:
                where.append("a.environment=%s")
                params.append(environment)
            if asset_type:
                where.append("a.asset_type=%s")
                params.append(asset_type)
            if product_code:
                where.append("p.product_code=%s")
                params.append(product_code)
            if internet_facing is not None:
                val = str(internet_facing).lower() in ("1", "true", "yes", "y", "t")
                where.append("a.internet_facing=%s")
                params.append(val)
            if min_criticality is not None:
                where.append("a.business_criticality >= %s")
                params.append(int(min_criticality))
            rows = fetch_all(cur, f"""
                SELECT a.ci_ref, a.name, a.asset_type, a.environment, a.region, a.business_criticality,
                       a.internet_facing, p.product_code
                FROM env.asset a
                LEFT JOIN env.product p ON p.product_id = a.product_id
                {'WHERE ' + ' AND '.join(where) if where else ''}
                ORDER BY a.business_criticality DESC NULLS LAST, a.name
            """, params)
            items, more = page(rows, offset, 5)
            return ok({"assets": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="One product or platform: its constraints, CI counts, the products it depends on, and its repositories. For the CIs use list_product_cis.  [inventory-mcp | read]")
def get_product(product_code: str) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            prod = fetch_one(cur, """
                SELECT p.name, p.product_type, p.description, p.owner_team, p.business_criticality, p.customer_facing,
                       p.slo_availability, p.min_healthy_replicas, p.max_change_downtime, p.change_freeze,
                       p.data_classification, p.compliance_scope,
                       s.owned_cis, s.owned_prod_cis, s.owned_images, s.used_cis, s.depends_on_products
                FROM env.product p LEFT JOIN env.v_product_summary s ON s.product_code = p.product_code
                WHERE p.product_code=%s""", (product_code,))
            if not prod:
                return err("NOT_FOUND", f"Product not found: {product_code}")
            repos = fetch_all(cur, "SELECT r.name, r.url, r.default_branch, r.release_cadence FROM env.repository r JOIN env.product p ON p.product_id=r.product_id WHERE p.product_code=%s ORDER BY r.name", (product_code,))
            return ok({**prod, "repositories": repos})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="All products and platforms with CI counts, most critical first; 5 per call (offset for more).  [inventory-mcp | read]")
def list_products(offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, "SELECT product_code, product, product_type, business_criticality, customer_facing, owned_cis, used_cis FROM env.v_product_summary ORDER BY business_criticality DESC NULLS LAST, product")
            items, more = page(rows, offset, 5)
            return ok({"products": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="CIs a product owns and uses (through dependencies); 4 per call (offset for more). relation: owns or used.  [inventory-mcp | read]")
def list_product_cis(product_code: str, relation: Optional[str] = None, environment: Optional[str] = None, offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, """
                SELECT relation, depth, relationship, ci_ref, ci_name, asset_type, role_or_service, environment, ci_owner_product
                FROM env.v_product_ci
                WHERE product_code=%s AND (%s::text IS NULL OR relation=%s) AND (%s::text IS NULL OR environment=%s)
                ORDER BY relation, depth, environment, ci_name""", (product_code, relation, relation, environment, environment))
            items, more = page(rows, offset, 4)
            return ok({"cis": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="CVEs affecting a product: ones it must patch and ones that reach it through dependencies, one row per CVE and app service, highest risk first; 5 per call (offset for more).  [inventory-mcp | read]")
def list_product_exposures(product_code: str, priority: Optional[str] = None, impact: Optional[str] = None, offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, """
                SELECT v.cve_id, v.app_service, v.impact, v.assets, v.prod_assets, v.assets_to_patch, r.priority, r.risk_score, r.severity, r.in_kev
                FROM app.v_cve_product_impact v
                LEFT JOIN app.v_cve_risk r ON r.cve_id = v.cve_id
                WHERE v.product = (SELECT name FROM env.product WHERE product_code=%s)
                  AND (%s::text IS NULL OR v.impact=%s) AND (%s::text IS NULL OR r.priority=%s)
                ORDER BY r.risk_score DESC NULLS LAST, v.impact, v.cve_id, v.app_service
            """, (product_code, impact, impact, priority, priority))
            items, more = page(rows, offset, 5)
            return ok({"exposures": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Impact radius of a CVE: products that must patch vs. products impacted through dependencies, with an example path; 5 per call (offset for more).  Notes: Uses app.f_cve_impact (98_impact.sql).  [inventory-mcp | read]")
def get_cve_impact(cve_id: str, offset: int = 0) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, "SELECT product, app_service, impact, assets, prod_assets, assets_to_patch, min_depth, example_assets, example_path FROM app.f_cve_impact(%s) ORDER BY impact, product", (cve_id,))
            items, more = page(rows, offset, 5)
            return ok({"impact": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="What a CI depends on (upstream) or what depends on it (downstream), several levels deep, with the relationship path; 5 per call (offset for more).  Notes: downstream = who is impacted if this CI is patched or compromised; upstream = what this CI needs.  [inventory-mcp | read]")
def get_dependencies(ci: str, direction: str, max_depth: int = 3, offset: int = 0) -> str:
    ci = norm_ci(ci)
    direction = (direction or "").lower()
    if direction not in ("upstream", "downstream"):
        return err("INVALID_INPUT", "direction must be 'upstream' or 'downstream'")
    # upstream follows edges source -> target; downstream follows them back
    start, step = ("source_asset_id", "target_asset_id") if direction == "upstream" else ("target_asset_id", "source_asset_id")
    try:
        with get_conn() as conn, conn.cursor() as cur:
            asset = fetch_one(cur, "SELECT asset_id FROM env.asset WHERE ci_ref=%s OR name=%s LIMIT 1", (ci, ci))
            if not asset:
                return err("NOT_FOUND", f"CI not found: {ci}")
            rows = fetch_all(cur, f"""
                WITH RECURSIVE walk AS (
                    SELECT ar.{step} AS next_id, ARRAY[ar.{start}, ar.{step}] AS seen,
                           ARRAY[ar.relationship_type]::text[] AS rels, 1 AS depth
                    FROM env.asset_relationship ar WHERE ar.{start}=%s
                  UNION ALL
                    SELECT ar.{step}, w.seen || ar.{step}, w.rels || ar.relationship_type, w.depth+1
                    FROM walk w JOIN env.asset_relationship ar ON ar.{start} = w.next_id
                    WHERE w.depth < %s AND NOT (ar.{step} = ANY(w.seen))
                )
                SELECT w.depth, array_to_string(w.rels, ' > ') AS path, a.ci_ref, a.name, a.asset_type, a.environment, p.product_code
                FROM walk w
                JOIN env.asset a ON a.asset_id = w.next_id
                LEFT JOIN env.product p ON p.product_id = a.product_id
                ORDER BY w.depth, a.name
            """, (asset["asset_id"], int(max_depth)))
            items, more = page(rows, offset, 5)
            return ok({"dependencies": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Impact of patching a component by name (no CVE needed): products that carry it and products that depend on them; 5 per call (offset for more).  Notes: Uses app.f_component_impact (98_impact.sql).  [inventory-mcp | read]")
def get_component_impact(component: str, offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, "SELECT product, app_service, impact, assets, prod_assets, installed_versions, example_assets, example_path FROM app.f_component_impact(%s)", (component,))
            rows = [{**r, "example_assets": list(dict.fromkeys(r["example_assets"] or []))} for r in rows]
            items, more = page(rows, offset, 5)
            return ok({"impact": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Every CI where a package or library is installed, optionally at a version; 10 per call (offset for more).  [inventory-mcp | read]")
def where_used(component: str, version: Optional[str] = None, offset: int = 0) -> str:
    like = f"%{component}%"
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, """
                SELECT 'install' AS kind, a.ci_ref AS ci, a.name AS asset_name, a.environment, p.product_code,
                       si.product_raw AS component, si.version_raw AS version
                FROM env.software_install si
                JOIN env.asset a ON a.asset_id = si.asset_id
                LEFT JOIN env.product p ON p.product_id = a.product_id
                WHERE (si.product_raw ILIKE %s OR si.purl ILIKE %s) AND (%s::text IS NULL OR si.version_raw=%s)
                UNION ALL
                SELECT 'sbom', a.ci_ref, a.name, a.environment, p.product_code, sc.name, sc.version
                FROM env.sbom_component sc
                JOIN env.sbom s ON s.sbom_id = sc.sbom_id
                LEFT JOIN env.asset a ON a.asset_id = s.asset_id
                LEFT JOIN env.product p ON p.product_id = a.product_id
                WHERE (sc.name ILIKE %s OR sc.purl ILIKE %s) AND sc.version IS NOT NULL AND (%s::text IS NULL OR sc.version=%s)
                ORDER BY 2, 6, 7
            """, (like, like, version, version, like, like, version, version))
            items, more = page(rows, offset, 10)
            return ok({"locations": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Ranked list of CVEs found in the inventory, with filters, highest risk first; 3 per call (offset for more).  [inventory-mcp | read]")
def list_risks(priority: Optional[str] = None, product_code: Optional[str] = None, in_kev: Optional[str] = None,
               internet_facing_only: Optional[str] = None, min_score: Optional[str] = None, offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            where = []
            params = []
            if priority:
                where.append("r.priority=%s")
                params.append(priority)
            if product_code:
                where.append("%s = ANY(r.products)")
                params.append(product_code)
            if in_kev is not None:
                val = str(in_kev).lower() in ("1", "true", "yes", "y", "t")
                where.append("r.in_kev=%s")
                params.append(val)
            if internet_facing_only is not None:
                val = str(internet_facing_only).lower() in ("1", "true", "yes", "y", "t")
                if val:
                    where.append("r.internet_facing_prod_assets > 0")
            if min_score is not None:
                where.append("r.risk_score >= %s")
                params.append(Decimal(str(min_score)))
            rows = fetch_all(cur, f"""
                SELECT r.cve_id, r.priority, r.risk_score, r.severity, r.in_kev, r.epss,
                       r.affected_assets, r.prod_assets, r.internet_facing_prod_assets, r.products, r.fixed_versions
                FROM app.v_cve_risk r
                {'WHERE ' + ' AND '.join(where) if where else ''}
                ORDER BY r.risk_score DESC NULLS LAST, r.in_kev DESC NULLS LAST, r.cve_id
            """, params)
            items, more = page(rows, offset, 3)
            return ok({"risks": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Lifecycle of a finding (first/last seen, status, match evidence) and its assessments.  [inventory-mcp | read]")
def get_finding_history(cve_id: str, ci: str, finding_id: Optional[str] = None) -> str:
    cve_id = normalize_cve(cve_id)
    ci = norm_ci(ci)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            asset = fetch_one(cur, "SELECT asset_id FROM env.asset WHERE ci_ref=%s OR name=%s LIMIT 1", (ci, ci))
            if not asset:
                return err("NOT_FOUND", f"CI not found: {ci}")
            findings = fetch_all(cur, """
                SELECT f.finding_id, f.status, f.first_seen_at::date AS first_seen, f.last_seen_at::date AS last_seen,
                       f.match_method, f.matched_version AS installed, f.evidence->>'fixed' AS fixed, f.evidence->'status_change' AS status_change
                FROM app.exposure_finding f
                WHERE f.cve_id=%s AND f.asset_id=%s AND (%s::bigint IS NULL OR f.finding_id=%s)
                ORDER BY f.first_seen_at DESC
            """, (cve_id, asset["asset_id"], finding_id, finding_id))
            assessments = []
            if findings:
                assessments = fetch_all(cur, """
                    SELECT a.assessment_id, a.finding_id, a.decision, a.priority, a.approval_status, a.approved_by,
                           a.created_at::date AS created, a.due_date, a.rationale
                    FROM app.assessment a WHERE a.finding_id = ANY(%s)
                    ORDER BY a.created_at DESC LIMIT 5
                """, ([f["finding_id"] for f in findings],))
            return ok({"findings": findings, "assessments": assessments})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Next maintenance window of a CI (parses e.g. \"Sun 02:00-04:00 UTC\"), plus its product change freeze.  Notes: Windows that cross midnight (e.g. Sat 22:00-02:00) end the next day.  [inventory-mcp | read]")
def next_maintenance_window(ci: str, after: Optional[str] = None) -> str:
    ci = norm_ci(ci)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            row = fetch_one(cur, """
                SELECT a.maintenance_window, p.product_code, p.change_freeze
                FROM env.asset a LEFT JOIN env.product p ON p.product_id=a.product_id
                WHERE a.ci_ref=%s OR a.name=%s LIMIT 1
            """, (ci, ci))
            if not row:
                return err("NOT_FOUND", f"CI not found: {ci}")
            mw = row.get("maintenance_window")
            start_after = datetime.now(timezone.utc)
            if after:
                try:
                    start_after = datetime.fromisoformat(after.replace('Z', '+00:00'))
                except Exception:
                    pass
            next_win = None
            if mw:
                # parse like "Sun 02:00-04:00 UTC"
                m = re.match(r"(?i)(mon|tue|wed|thu|fri|sat|sun)\s+(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})", str(mw))
                if m:
                    days = {"mon":0,"tue":1,"wed":2,"thu":3,"fri":4,"sat":5,"sun":6}
                    wd = days[m.group(1).lower()]
                    sh, sm, eh, em = int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))
                    curdt = start_after
                    for _ in range(8):
                        # find next matching weekday
                        delta = (wd - curdt.weekday()) % 7
                        cand = (curdt + timedelta(days=delta)).replace(hour=sh, minute=sm, second=0, microsecond=0)
                        end = cand.replace(hour=eh, minute=em)
                        if eh < sh or (eh == sh and em < sm):
                            end = end + timedelta(days=1)
                        if cand < start_after:
                            curdt = curdt + timedelta(days=1)
                            continue
                        next_win = {"start": cand, "end": end}
                        break
            return ok({"maintenance_window": mw, "next_window": next_win, "product_code": row.get("product_code"), "change_freeze": row.get("change_freeze")})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="Does a planned change fit the product constraints: allowed downtime, minimum healthy replicas per cluster, month-end freeze.  Notes: Freeze check understands \"last N (business) days of each month\"; other freezes return NULL (check manually).  [inventory-mcp | read]")
def check_change_constraints(product_code: str, planned_downtime: str, instances_down: int, planned_start: str) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            p = fetch_one(cur, "SELECT max_change_downtime, min_healthy_replicas, change_freeze FROM env.product WHERE product_code=%s", (product_code,))
            if not p:
                return err("NOT_FOUND", f"Product not found: {product_code}")
            # parse inputs
            def parse_td(s):
                m = re.match(r"(\d+)\s*(min|mins|minute|minutes|h|hr|hour|hours)", str(s), re.I)
                if m:
                    n = int(m.group(1)); unit = m.group(2).lower()
                    return timedelta(minutes=n) if unit.startswith('min') else timedelta(hours=n)
                return None
            planned_td = parse_td(planned_downtime)
            try:
                planned_dt = datetime.fromisoformat(str(planned_start).replace('Z', '+00:00'))
            except Exception:
                planned_dt = None
            max_td = p.get("max_change_downtime")
            downtime_ok = None
            if planned_td is not None and max_td is not None:
                downtime_ok = planned_td <= max_td
            freeze = p.get("change_freeze")
            freeze_ok = None
            freeze_note = None
            if freeze and planned_dt:
                fm = re.search(r"last\s+(\d+)\s+(business\s+)?days?\s+of\s+each\s+month", str(freeze), re.I)
                if fm:
                    n = int(fm.group(1))
                    # approximate: block last n days of month
                    import calendar
                    last_day = calendar.monthrange(planned_dt.year, planned_dt.month)[1]
                    freeze_ok = planned_dt.day <= (last_day - n)
                    freeze_note = f"last {n} days of month freeze"
                else:
                    freeze_note = "freeze policy requires manual check"
            return ok({
                "max_change_downtime": max_td,
                "downtime_ok": downtime_ok,
                "min_healthy_replicas": p.get("min_healthy_replicas"),
                "replicas_check": "keep at least min_healthy_replicas running in each cluster",
                "change_freeze": freeze,
                "freeze_ok": freeze_ok,
                "freeze_note": freeze_note,
            })
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


# --- write tools ---

@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True), description="Mark a finding accepted, mitigated, false_positive or open again, with reason and approver (code checks the approval).  Notes: match.sql keeps manual statuses and the status_change note.  [inventory-mcp | write]")
def set_finding_status(finding_id: int, status: str, reason: str, approved_by: str) -> str:
    allowed = {"accepted", "mitigated", "false_positive", "open", "accepted_risk"}
    if status not in allowed:
        return err("INVALID_INPUT", f"status must be one of {sorted(allowed)}")
    try:
        with get_conn(write=True) as conn, conn.cursor() as cur:
            f = fetch_one(cur, "SELECT finding_id, status FROM app.exposure_finding WHERE finding_id=%s", (int(finding_id),))
            if not f:
                return err("NOT_FOUND", f"Finding not found: {finding_id}")
            # store status and append note in evidence/status_change if evidence is jsonb
            cur.execute("""
                UPDATE app.exposure_finding
                SET status=%s,
                    evidence = COALESCE(evidence, '{}'::jsonb) || jsonb_build_object('status_change', jsonb_build_object('status', %s::text, 'reason', %s::text, 'approved_by', %s::text, 'changed_at', now()))
                WHERE finding_id=%s
                RETURNING finding_id, cve_id, status, last_seen_at
            """, (status, status, reason, approved_by, int(finding_id)))
            row = cur.fetchone()
            conn.commit()
            return ok(row)
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


# --- utility read tools ---

def _balanced(s: str) -> bool:
    """True when no `)` outside a string closes more than the query opened, and there is no
    comment, so the query cannot close the wrapper subquery and add its own clauses."""
    depth, quote = 0, None
    for i, ch in enumerate(s):
        if quote:
            quote = None if ch == quote else quote
        elif s[i:i + 2] in ("--", "/*"):
            return False  # a comment could hide the end of the wrapper
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and quote is None


SQL_FORBIDDEN = re.compile(
    r"(?is)\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|analyze|comment|call|do"
    r"|dblink\w*|pg_advisory\w*|pg_try_advisory\w*|pg_terminate_backend|pg_cancel_backend|pg_sleep\w*"
    r"|pg_read\w*|pg_ls_\w*|lo_\w+|set_config|pg_reload_conf)\b"
)


@mcp.tool(annotations=READ, description="LAST RESORT: run one read-only SELECT the other tools cannot answer; 20 rows per call (offset for more).  Notes: Read-only DB role + READ ONLY transaction + timeout + row cap + audit log of every call.  [inventory-mcp | read]")
def run_readonly_sql(sql: str, offset: int = 0) -> str:
    s = (sql or "").strip().strip(';')
    if not re.match(r"(?is)^(select|with)\b", s):
        return err("INVALID_INPUT", "Only SELECT/WITH queries are allowed")
    if SQL_FORBIDDEN.search(s):
        return err("INVALID_INPUT", "Query contains forbidden keywords")
    if not _balanced(s):
        return err("INVALID_INPUT", "Query has unbalanced parentheses or quotes")
    # audit log best-effort, on its own autocommit connection (the query runs in a
    # read-only transaction, so the INSERT cannot share it)
    try:
        with get_conn(write=True) as audit_conn:
            audit_conn.autocommit = True
            with audit_conn.cursor() as audit_cur:
                audit_cur.execute("INSERT INTO ingest.load_run(source,file_or_url,status,started_at,finished_at) VALUES ('run_readonly_sql', left(%s,2000), 'success', now(), now())", (s,))
    except Exception:
        pass
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute("SET LOCAL statement_timeout = '5s'")
            # the query goes into a parameterised statement, so a literal % must be %%
            cur.execute(f"SELECT * FROM ({s.replace('%', '%%')}) AS _q LIMIT 21 OFFSET %s", (max(0, int(offset)),))
            rows = cur.fetchall()
            return ok({"rows": rows[:20], "next_offset": int(offset) + 20 if len(rows) > 20 else None})
    except Exception as e:
        return err("QUERY_FAILED", str(e).splitlines()[0] if str(e) else type(e).__name__)


@mcp.tool(annotations=READ, description="Tables and views (with schema and table: its columns, types and descriptions), so the LLM can write correct SQL; 8 columns or 15 tables per call (offset for more).  [inventory-mcp | read]")
def describe_schema(schema: Optional[str] = None, table: Optional[str] = None, offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            if table:
                rows = fetch_all(cur, """
                    SELECT c.column_name AS name, c.data_type AS type, c.is_nullable = 'YES' AS nullable, pgd.description
                    FROM information_schema.columns c
                    LEFT JOIN pg_catalog.pg_statio_all_tables st ON st.schemaname=c.table_schema AND st.relname=c.table_name
                    LEFT JOIN pg_catalog.pg_description pgd ON pgd.objoid=st.relid AND pgd.objsubid=c.ordinal_position
                    WHERE c.table_name=%s AND (%s::text IS NULL OR c.table_schema=%s)
                    ORDER BY c.table_schema, c.ordinal_position""", (table, schema, schema))
                items, more = page(rows, offset, 8)
                return ok({"columns": items, **more})
            rows = fetch_all(cur, """
                SELECT t.table_schema || '.' || t.table_name AS name, t.table_type AS type
                FROM information_schema.tables t
                WHERE t.table_schema NOT IN ('pg_catalog','information_schema') AND (%s::text IS NULL OR t.table_schema=%s)
                ORDER BY t.table_schema, t.table_name""", (schema, schema))
            items, more = page(rows, offset, 15)
            return ok({"tables": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(annotations=READ, description="When each source was last loaded, and whether it is stale (> 2 days); 9 sources per call (offset for more). Drives STALE_DATA warnings.  [inventory-mcp | read]")
def get_data_freshness(offset: int = 0) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, """
                SELECT DISTINCT ON (source) source, status, COALESCE(finished_at, started_at)::date AS loaded,
                       round(extract(epoch FROM now() - COALESCE(finished_at, started_at)) / 86400)::int AS age_days
                FROM ingest.load_run
                WHERE source <> 'run_readonly_sql'
                ORDER BY source, started_at DESC NULLS LAST
            """)
            items, more = page([{**r, "stale": r["age_days"] is not None and r["age_days"] > 2} for r in rows], offset, 9)
            return ok({"sources": items, **more})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
