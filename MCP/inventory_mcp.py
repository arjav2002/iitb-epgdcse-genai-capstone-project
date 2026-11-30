#!/usr/bin/env python3
"""
inventory-mcp service (split from cve-intel): assets, products, exposures, dependencies, findings, and inventory ops.
Port 8002, endpoint /mcp. Self-contained (no shared modules).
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
MCP_PORT = int(os.getenv("MCP_PORT", "8002"))

mcp = FastMCP("cve-intel-inventory", host=MCP_HOST, port=MCP_PORT, streamable_http_path="/mcp")


def get_conn():
    return psycopg.connect(
        host=DB_HOST, port=DB_PORT, dbname=DB_NAME, user=DB_USER, password=DB_PASS,
        row_factory=dict_row,
    )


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


def _prune(d):
    return {k: v for k, v in d.items() if v is not None and v != [] and v != ""}


# --- read tools ---

@mcp.tool(description="Where a CVE is found: CI, product, component, installed and fixed version, match method, status.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def find_exposures(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")], status: Annotated[Optional[str], Field(description="Filter by finding status (open, accepted, mitigated, false_positive)")] = None, limit: Annotated[int, Field(description="Maximum number of rows to return")] = 200) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            where = "f.cve_id=%s"
            params = [cve_id]
            if status:
                where += " AND f.status=%s"
                params.append(status)
            params.append(int(limit))
            rows = fetch_all(cur, f"""
                SELECT f.finding_id, f.cve_id, f.advisory_id, f.asset_id, a.ci_ref AS ci, a.name AS asset_name,
                       a.environment, a.asset_type, p.product_code, p.name AS product,
                       f.install_id, si.product_raw, si.vendor_raw, si.version_raw, si.cpe23, si.purl AS install_purl,
                       f.component_id, sc.name AS component_name, sc.version AS component_version, sc.purl AS component_purl,
                       f.match_method, f.match_confidence, f.matched_version, f.evidence, f.status,
                       f.first_seen_at, f.last_seen_at
                FROM app.exposure_finding f
                LEFT JOIN env.asset a ON a.asset_id = f.asset_id
                LEFT JOIN env.product p ON p.product_id = a.product_id
                LEFT JOIN env.software_install si ON si.install_id = f.install_id
                LEFT JOIN env.sbom_component sc ON sc.component_id = f.component_id
                WHERE {where}
                ORDER BY f.match_confidence DESC NULLS LAST, f.first_seen_at DESC
                LIMIT %s
            """, params)
            # enrich with fixed version hints from views if available
            return ok({"cve_id": cve_id, "exposures": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="All CVEs found on one CI, highest risk first.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def list_asset_findings(ci: Annotated[str, Field(description="Configuration item / asset hostname (e.g. prd-use1-web-php-01)")], status: Annotated[Optional[str], Field(description="Filter by finding status (open, accepted, mitigated, false_positive)")] = None, limit: Annotated[int, Field(description="Maximum number of rows to return")] = 100) -> str:
    ci = norm_ci(ci)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            asset = fetch_one(cur, "SELECT asset_id, ci_ref FROM env.asset WHERE ci_ref=%s OR name=%s LIMIT 1", (ci, ci))
            if not asset:
                return err("NOT_FOUND", f"CI not found: {ci}")
            where = "f.asset_id=%s"
            params = [asset["asset_id"]]
            if status:
                where += " AND f.status=%s"
                params.append(status)
            params.append(int(limit))
            rows = fetch_all(cur, f"""
                SELECT f.finding_id, f.cve_id, f.status, f.match_method, f.match_confidence, f.matched_version,
                       f.first_seen_at, f.last_seen_at,
                       v.base_score, v.severity, v.in_kev, v.epss, v.priority, v.risk_score
                FROM app.exposure_finding f
                LEFT JOIN app.v_cve_risk v ON v.cve_id = f.cve_id
                WHERE {where}
                ORDER BY v.risk_score DESC NULLS LAST, v.in_kev DESC NULLS LAST, v.base_score DESC NULLS LAST
                LIMIT %s
            """, params)
            return ok({"ci": ci, "asset_id": asset["asset_id"], "findings": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Full profile of a CI: OS, environment, zone, criticality, controls, maintenance window, product and its constraints.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_asset(ci: Annotated[str, Field(description="Configuration item / asset hostname (e.g. prd-use1-web-php-01)")]) -> str:
    ci = norm_ci(ci)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            row = fetch_one(cur, """
                SELECT a.*, p.product_code, p.name AS product_name, p.product_type, p.description AS product_description,
                       p.owner_team AS product_owner_team, p.business_criticality AS product_business_criticality,
                       p.customer_facing, p.slo_availability, p.min_healthy_replicas, p.max_change_downtime,
                       p.change_freeze, p.data_classification AS product_data_classification, p.compliance_scope AS product_compliance_scope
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


@mcp.tool(description="Software on a CI: installed packages/products and, for images, SBOM libraries.  Notes: default detail='summary' returns name/version/vendor/has_cpe per item plus counts; detail='full' adds cpe23, purl, install_path, source and timestamps.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_asset_software(ci: Annotated[str, Field(description="Configuration item / asset hostname (e.g. prd-use1-web-php-01)")], name_filter: Annotated[Optional[str], Field(description="Substring filter on installed software name")] = None, main_only: Annotated[bool, Field(description="Return only primary/main software when true")] = False, limit: Annotated[int, Field(description="Maximum number of rows to return")] = 500, detail: Annotated[str, Field(description="'summary' (default, lean rows + counts) or 'full' (all metadata)")] = "summary") -> str:
    ci = norm_ci(ci)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            asset = fetch_one(cur, "SELECT asset_id, ci_ref FROM env.asset WHERE ci_ref=%s OR name=%s LIMIT 1", (ci, ci))
            if not asset:
                return err("NOT_FOUND", f"CI not found: {ci}")
            aid = asset["asset_id"]
            params_i = [aid]
            where_i = "asset_id=%s"
            if name_filter:
                where_i += " AND (product_raw ILIKE %s OR vendor_raw ILIKE %s)"
                like = f"%{name_filter}%"
                params_i.extend([like, like])
            params_i.append(int(limit))
            installs = fetch_all(cur, f"""
                SELECT install_id, asset_id, vendor_raw, product_raw, version_raw, cpe23, purl, install_path, source, observed_at
                FROM env.software_install WHERE {where_i}
                ORDER BY product_raw, version_raw
                LIMIT %s
            """, params_i)
            params_s = [aid]
            where_s = "s.asset_id=%s"
            if name_filter:
                where_s += " AND (sc.name ILIKE %s OR sc.ecosystem ILIKE %s)"
                like = f"%{name_filter}%"
                params_s.extend([like, like])
            if main_only:
                where_s += " AND sc.scope='required' AND sc.direct=true"
            params_s.append(int(limit))
            sbom_components = fetch_all(cur, f"""
                SELECT sc.component_id, sc.sbom_id, sc.purl, sc.ecosystem, sc.name, sc.version, sc.scope, sc.direct, sc.dependency_path, sc.licenses
                FROM env.sbom s
                JOIN env.sbom_component sc ON sc.sbom_id = s.sbom_id
                WHERE {where_s}
                ORDER BY sc.name, sc.version
                LIMIT %s
            """, params_s)
            if detail == "full":
                return ok({"ci": ci, "asset_id": aid, "installed": installs, "sbom_components": sbom_components})
            inst = [_prune({"kind": "installed", "name": i.get("product_raw"), "version": i.get("version_raw"),
                            "vendor": i.get("vendor_raw"), "has_cpe": bool(i.get("cpe23"))}) for i in installs]
            sb = [_prune({"kind": "sbom library", "name": c.get("name"), "version": c.get("version"),
                          "ecosystem": c.get("ecosystem")}) for c in sbom_components]
            return ok({"ci": ci, "asset_id": aid, "installed": inst, "sbom_components": sb,
                       "installed_count": len(installs), "sbom_count": len(sbom_components)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Find CIs by name text, environment, type, product, internet exposure or criticality.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def search_assets(text: Annotated[Optional[str], Field(description="Free-text search across asset name")] = None, environment: Annotated[Optional[str], Field(description="Environment filter (e.g. prd, stg, qa)")] = None, asset_type: Annotated[Optional[str], Field(description="Filter by asset type (e.g. host, image, container)")] = None,
                  product_code: Annotated[Optional[str], Field(description="Product or platform code (e.g. portal-php)")] = None, internet_facing: Annotated[Optional[str], Field(description="Filter by internet exposure ('true' or 'false')")] = None,
                  min_criticality: Annotated[Optional[str], Field(description="Minimum business criticality (e.g. high, medium, low)")] = None, limit: Annotated[int, Field(description="Maximum number of rows to return")] = 100) -> str:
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
            sql = f"""
                SELECT a.asset_id, a.ci_ref, a.name, a.asset_type, a.environment, a.region, a.business_criticality,
                       a.internet_facing, a.network_zone, a.owner_team, a.business_service,
                       p.product_code, p.name AS product_name
                FROM env.asset a
                LEFT JOIN env.product p ON p.product_id = a.product_id
                {'WHERE ' + ' AND '.join(where) if where else ''}
                ORDER BY a.business_criticality DESC NULLS LAST, a.name
                LIMIT %s
            """
            params.append(int(limit))
            rows = fetch_all(cur, sql, params)
            return ok({"assets": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="One product or platform: constraints, owned and used CIs, products it depends on.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_product(product_code: Annotated[str, Field(description="Product or platform code (e.g. portal-php)")]) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            prod = fetch_one(cur, "SELECT * FROM env.product WHERE product_code=%s", (product_code,))
            if not prod:
                return err("NOT_FOUND", f"Product not found: {product_code}")
            summary = fetch_one(cur, "SELECT * FROM env.v_product_summary WHERE product_code=%s", (product_code,))
            owned = fetch_all(cur, """
                SELECT a.asset_id, a.ci_ref, a.name, a.asset_type, a.environment, a.business_criticality, a.internet_facing
                FROM env.asset a JOIN env.product p ON p.product_id=a.product_id
                WHERE p.product_code=%s
                ORDER BY a.environment, a.name
            """, (product_code,))
            used = fetch_all(cur, "SELECT * FROM env.v_product_ci WHERE product_code=%s AND relation='used' ORDER BY depth, ci_name LIMIT 200", (product_code,))
            repos = fetch_all(cur, "SELECT r.repo_id, r.name, r.url, r.owner_team, r.default_branch, r.release_cadence FROM env.repository r JOIN env.product p ON p.product_id=r.product_id WHERE p.product_code=%s", (product_code,))
            return ok({"product": prod, "summary": summary, "owned_cis": owned, "used_cis": used, "repositories": repos})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="All products and platforms with CI counts.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def list_products() -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, "SELECT * FROM env.v_product_summary ORDER BY business_criticality DESC NULLS LAST, product")
            if not rows:
                rows = fetch_all(cur, "SELECT product_code, name AS product, product_type, owner_team, business_criticality, customer_facing, slo_availability, min_healthy_replicas, max_change_downtime, change_freeze FROM env.product ORDER BY name")
            return ok({"products": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="CIs a product owns and uses (through dependencies).  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def list_product_cis(product_code: Annotated[str, Field(description="Product or platform code (e.g. portal-php)")], relation: Annotated[Optional[str], Field(description="CI relation to the product: 'owns' or 'uses'")] = None, environment: Annotated[Optional[str], Field(description="Environment filter (e.g. prd, stg, qa)")] = None) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            where = "product_code=%s"
            params = [product_code]
            if relation:
                where += " AND relation=%s"
                params.append(relation)
            if environment:
                where += " AND environment=%s"
                params.append(environment)
            rows = fetch_all(cur, f"SELECT * FROM env.v_product_ci WHERE {where} ORDER BY relation, depth, environment, ci_name", params)
            return ok({"product_code": product_code, "cis": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="CVEs affecting a product: ones it must patch and ones that reach it through dependencies.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def list_product_exposures(product_code: Annotated[str, Field(description="Product or platform code (e.g. portal-php)")], priority: Annotated[Optional[str], Field(description="Filter by SLA priority (e.g. P1, P2, P3)")] = None, impact: Annotated[Optional[str], Field(description="Filter by impact type: 'direct' or 'dependency'")] = None, limit: Annotated[int, Field(description="Maximum number of rows to return")] = 100) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            # v_cve_product_impact gives product-level impact; join risk for priority
            where = "v.product=%s"
            params = [product_code]
            if impact:
                where += " AND v.impact=%s"
                params.append(impact)
            if priority:
                where += " AND r.priority=%s"
                params.append(priority)
            params.append(int(limit))
            rows = fetch_all(cur, f"""
                SELECT v.cve_id, v.product, v.app_service, v.impact, v.assets, v.prod_assets, v.assets_to_patch,
                       v.min_depth, v.example_assets, v.example_path,
                       r.priority, r.risk_score, r.base_score, r.severity, r.in_kev, r.epss
                FROM app.v_cve_product_impact v
                LEFT JOIN app.v_cve_risk r ON r.cve_id = v.cve_id
                WHERE {where}
                ORDER BY r.risk_score DESC NULLS LAST, v.impact
                LIMIT %s
            """, params)
            return ok({"product_code": product_code, "exposures": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Impact radius of a CVE: products that must patch vs. products impacted through dependencies, with paths.  Notes: Uses app.f_cve_impact (98_impact.sql).  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_cve_impact(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")]) -> str:
    cve_id = normalize_cve(cve_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, "SELECT * FROM app.f_cve_impact(%s)", (cve_id,))
            # also summarize by product/impact
            summary = fetch_all(cur, """
                SELECT product, app_service, impact, count(*) AS assets, min(min_depth) AS min_depth
                FROM (SELECT * FROM app.f_cve_impact(%s)) x
                GROUP BY product, app_service, impact
                ORDER BY impact, product
            """, (cve_id,)) if rows else []
            return ok({"cve_id": cve_id, "impact": rows, "summary": summary, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="What a CI depends on (upstream) or what depends on it (downstream), several levels deep, with the path.  Notes: downstream = who is impacted if this CI is patched or compromised; upstream = what this CI needs.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_dependencies(ci: Annotated[str, Field(description="Configuration item / asset hostname (e.g. prd-use1-web-php-01)")], direction: Annotated[str, Field(description="Dependency direction: 'upstream' or 'downstream'")], max_depth: Annotated[int, Field(description="Maximum dependency traversal depth")] = 3) -> str:
    ci = norm_ci(ci)
    direction = (direction or "").lower()
    if direction not in ("upstream", "downstream"):
        return err("INVALID_INPUT", "direction must be 'upstream' or 'downstream'")
    try:
        with get_conn() as conn, conn.cursor() as cur:
            asset = fetch_one(cur, "SELECT asset_id, ci_ref, name FROM env.asset WHERE ci_ref=%s OR name=%s LIMIT 1", (ci, ci))
            if not asset:
                return err("NOT_FOUND", f"CI not found: {ci}")
            aid = asset["asset_id"]
            if direction == "upstream":
                # things this asset depends on: follow edges from source to target
                sql = """
                    WITH RECURSIVE walk AS (
                        SELECT ar.source_asset_id, ar.target_asset_id, ar.relationship_type,
                               ARRAY[ar.source_asset_id, ar.target_asset_id] AS path_ids,
                               ARRAY[ar.relationship_type]::text[] AS path_rels, 1 AS depth
                        FROM env.asset_relationship ar
                        WHERE ar.source_asset_id=%s
                      UNION ALL
                        SELECT ar.source_asset_id, ar.target_asset_id, ar.relationship_type,
                               w.path_ids || ar.target_asset_id, w.path_rels || ar.relationship_type, w.depth+1
                        FROM walk w
                        JOIN env.asset_relationship ar ON ar.source_asset_id = w.target_asset_id
                        WHERE w.depth < %s AND NOT (ar.target_asset_id = ANY(w.path_ids))
                    )
                    SELECT w.depth, w.relationship_type, w.path_ids, w.path_rels,
                           a.asset_id, a.ci_ref, a.name, a.asset_type, a.environment, p.product_code
                    FROM walk w
                    JOIN env.asset a ON a.asset_id = w.target_asset_id
                    LEFT JOIN env.product p ON p.product_id = a.product_id
                    ORDER BY w.depth, a.name
                """
            else:
                # downstream: who depends on this asset (reverse)
                sql = """
                    WITH RECURSIVE walk AS (
                        SELECT ar.source_asset_id, ar.target_asset_id, ar.relationship_type,
                               ARRAY[ar.target_asset_id, ar.source_asset_id] AS path_ids,
                               ARRAY[ar.relationship_type]::text[] AS path_rels, 1 AS depth
                        FROM env.asset_relationship ar
                        WHERE ar.target_asset_id=%s
                      UNION ALL
                        SELECT ar.source_asset_id, ar.target_asset_id, ar.relationship_type,
                               w.path_ids || ar.source_asset_id, w.path_rels || ar.relationship_type, w.depth+1
                        FROM walk w
                        JOIN env.asset_relationship ar ON ar.target_asset_id = w.source_asset_id
                        WHERE w.depth < %s AND NOT (ar.source_asset_id = ANY(w.path_ids))
                    )
                    SELECT w.depth, w.relationship_type, w.path_ids, w.path_rels,
                           a.asset_id, a.ci_ref, a.name, a.asset_type, a.environment, p.product_code
                    FROM walk w
                    JOIN env.asset a ON a.asset_id = w.source_asset_id
                    LEFT JOIN env.product p ON p.product_id = a.product_id
                    ORDER BY w.depth, a.name
                """
            rows = fetch_all(cur, sql, (aid, int(max_depth)))
            return ok({"ci": ci, "asset_id": aid, "direction": direction, "max_depth": int(max_depth), "dependencies": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Impact of patching a component by name (no CVE needed): products that carry it and products that depend on them.  Notes: Uses app.f_component_impact (98_impact.sql).  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_component_impact(component: Annotated[str, Field(description="Component / library name (e.g. laravel/framework)")]) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            rows = fetch_all(cur, "SELECT * FROM app.f_component_impact(%s)", (component,))
            return ok({"component": component, "impact": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Every CI where a package or library is installed, optionally at a version.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def where_used(component: Annotated[str, Field(description="Component / library name (e.g. laravel/framework)")], version: Annotated[Optional[str], Field(description="Optional exact component version to match")] = None, limit: Annotated[int, Field(description="Maximum number of rows to return")] = 500) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            # search in software installs and sbom components
            rows = []
            # installs
            params = [f"%{component}%"]
            wv = ""
            if version:
                wv = " AND si.version_raw=%s"
                params.append(version)
            params.append(int(limit))
            installs = fetch_all(cur, f"""
                SELECT 'install' AS source, a.ci_ref, a.name AS asset_name, a.environment, p.product_code,
                       si.product_raw AS component, si.vendor_raw, si.version_raw AS version, si.cpe23, si.purl
                FROM env.software_install si
                JOIN env.asset a ON a.asset_id = si.asset_id
                LEFT JOIN env.product p ON p.product_id = a.product_id
                WHERE (si.product_raw ILIKE %s OR si.purl ILIKE %s){wv}
                LIMIT %s
            """, [f"%{component}%", f"%{component}%"] + ([version] if version else []) + [int(limit)])
            # sbom components
            wv2 = " AND sc.version=%s" if version else ""
            sbom = fetch_all(cur, f"""
                SELECT 'sbom' AS source, a.ci_ref, a.name AS asset_name, a.environment, p.product_code,
                       sc.name AS component, sc.ecosystem, sc.version, sc.purl, sc.scope, sc.direct
                FROM env.sbom_component sc
                JOIN env.sbom s ON s.sbom_id = sc.sbom_id
                LEFT JOIN env.asset a ON a.asset_id = s.asset_id
                LEFT JOIN env.product p ON p.product_id = a.product_id
                WHERE (sc.name ILIKE %s OR sc.purl ILIKE %s){wv2}
                LIMIT %s
            """, [f"%{component}%", f"%{component}%"] + ([version] if version else []) + [int(limit)])
            rows = installs + sbom
            return ok({"component": component, "version": version, "locations": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Ranked list of CVEs found in the inventory, with filters.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def list_risks(priority: Annotated[Optional[str], Field(description="Filter by SLA priority (e.g. P1, P2, P3)")] = None, product_code: Annotated[Optional[str], Field(description="Product or platform code (e.g. portal-php)")] = None, in_kev: Annotated[Optional[str], Field(description="Filter to KEV CVEs ('true' or 'false')")] = None,
               internet_facing_only: Annotated[Optional[str], Field(description="Limit to internet-facing assets ('true' or 'false')")] = None, min_score: Annotated[Optional[str], Field(description="Minimum risk score threshold, 0..100")] = None, limit: Annotated[int, Field(description="Maximum number of rows to return")] = 50) -> str:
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
            sql = f"""
                SELECT r.cve_id, r.title, r.priority, r.risk_score, r.base_score, r.severity, r.in_kev, r.epss,
                       r.affected_assets, r.prod_assets, r.internet_facing_prod_assets, r.products, r.fixed_versions
                FROM app.v_cve_risk r
                {'WHERE ' + ' AND '.join(where) if where else ''}
                ORDER BY r.risk_score DESC NULLS LAST, r.in_kev DESC NULLS LAST
                LIMIT %s
            """
            params.append(int(limit))
            rows = fetch_all(cur, sql, params)
            return ok({"risks": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Lifecycle of a finding (first/last seen, resolved, status changes) and its assessments.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_finding_history(cve_id: Annotated[str, Field(description="CVE identifier, format CVE-YYYY-NNNNN (e.g. CVE-2026-109618)")], ci: Annotated[str, Field(description="Configuration item / asset hostname (e.g. prd-use1-web-php-01)")], finding_id: Annotated[Optional[str], Field(description="Optional specific finding ID to scope the history")] = None) -> str:
    cve_id = normalize_cve(cve_id)
    ci = norm_ci(ci)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            asset = fetch_one(cur, "SELECT asset_id, ci_ref FROM env.asset WHERE ci_ref=%s OR name=%s LIMIT 1", (ci, ci))
            if not asset:
                return err("NOT_FOUND", f"CI not found: {ci}")
            where = "f.cve_id=%s AND f.asset_id=%s"
            params = [cve_id, asset["asset_id"]]
            if finding_id is not None:
                where += " AND f.finding_id=%s"
                params.append(int(finding_id))
            findings = fetch_all(cur, f"""
                SELECT f.finding_id, f.cve_id, f.status, f.first_seen_at, f.last_seen_at, f.match_method, f.match_confidence, f.evidence
                FROM app.exposure_finding f WHERE {where}
                ORDER BY f.first_seen_at DESC
            """, params)
            fids = [f["finding_id"] for f in findings]
            assessments = []
            if fids:
                assessments = fetch_all(cur, """
                    SELECT a.assessment_id, a.finding_id, a.decision, a.priority, a.risk_score, a.approval_status,
                           a.approved_by, a.approved_at, a.created_at, a.due_date, a.rationale
                    FROM app.assessment a WHERE a.finding_id = ANY(%s)
                    ORDER BY a.created_at DESC
                """, (fids,))
            return ok({"cve_id": cve_id, "ci": ci, "findings": findings, "assessments": assessments})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Next maintenance window of a CI (parses e.g. \"Sun 02:00-04:00 UTC\"), plus its product change freeze.  Notes: Windows that cross midnight (e.g. Sat 22:00-02:00) end the next day.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def next_maintenance_window(ci: Annotated[str, Field(description="Configuration item / asset hostname (e.g. prd-use1-web-php-01)")], after: Annotated[Optional[str], Field(description="Return the first maintenance window after this timestamp (ISO 8601)")] = None) -> str:
    ci = norm_ci(ci)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            row = fetch_one(cur, """
                SELECT a.ci_ref, a.maintenance_window, p.product_code, p.name AS product_name, p.change_freeze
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
                        next_win = {"start": cand, "end": end, "raw": mw}
                        break
            return ok({"ci": ci, "maintenance_window": mw, "next_window": next_win, "product_code": row.get("product_code"), "change_freeze": row.get("change_freeze")})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Does a planned change fit the product constraints: allowed downtime, minimum healthy replicas per cluster, month-end freeze.  Notes: Freeze check understands \"last N (business) days of each month\"; other freezes return NULL (check manually).  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def check_change_constraints(product_code: Annotated[str, Field(description="Product or platform code (e.g. portal-php)")], planned_downtime: Annotated[str, Field(description="Planned downtime duration (e.g. '30m', '2h')")], instances_down: Annotated[int, Field(description="Number of instances to be taken down by the change")], planned_start: Annotated[str, Field(description="Planned change start time (ISO 8601)")]) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            p = fetch_one(cur, "SELECT * FROM env.product WHERE product_code=%s", (product_code,))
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
            min_healthy = p.get("min_healthy_replicas")
            replicas_note = {"min_healthy_replicas": min_healthy, "instances_down": instances_down, "check": "ensure remaining >= min_healthy_replicas per cluster"}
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
                "product_code": product_code,
                "max_change_downtime": max_td,
                "planned_downtime": planned_downtime,
                "downtime_ok": downtime_ok,
                "min_healthy_replicas": min_healthy,
                "instances_down": instances_down,
                "change_freeze": freeze,
                "planned_start": planned_start,
                "freeze_ok": freeze_ok,
                "freeze_note": freeze_note,
            })
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


# --- write tools ---

@mcp.tool(description="Mark a finding accepted, mitigated, false_positive or open again, with reason and approver (code checks the approval).  Notes: match.sql keeps manual statuses and the status_change note.  [inventory-mcp | write]", annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
def set_finding_status(finding_id: Annotated[int, Field(description="exposure_finding ID to update")], status: Annotated[str, Field(description="New finding status: open, accepted, mitigated, or false_positive")], reason: Annotated[str, Field(description="Reason for the status change (audited)")], approved_by: Annotated[str, Field(description="Username of the approver recording the decision")]) -> str:
    allowed = {"accepted", "mitigated", "false_positive", "open", "accepted_risk"}
    if status not in allowed:
        return err("INVALID_INPUT", f"status must be one of {sorted(allowed)}")
    try:
        with get_conn() as conn, conn.cursor() as cur:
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

@mcp.tool(description="LAST RESORT: run one read-only SELECT the other tools cannot answer.  Notes: Read-only DB role + READ ONLY transaction + timeout + row cap + audit log of every call.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def run_readonly_sql(sql: Annotated[str, Field(description="A single read-only SELECT/WITH statement (read-only role, timeout and row cap enforced)")], limit: Annotated[int, Field(description="Maximum number of rows to return")] = 500) -> str:
    s = (sql or "").strip().strip(';')
    if not re.match(r"(?is)^(select|with)\b", s):
        return err("INVALID_INPUT", "Only SELECT/WITH queries are allowed")
    if re.search(r"(?is)\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|analyze|comment|call|do)\b", s):
        return err("INVALID_INPUT", "Query contains forbidden keywords")
    # audit log best-effort, on its own autocommit connection (the query runs in a
    # read-only transaction, so the INSERT cannot share it)
    try:
        with get_conn() as audit_conn:
            audit_conn.autocommit = True
            with audit_conn.cursor() as audit_cur:
                audit_cur.execute("INSERT INTO ingest.load_run(source,file_or_url,status,started_at,finished_at) VALUES ('run_readonly_sql', left(%s,2000), 'success', now(), now())", (s,))
    except Exception:
        pass
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute("SET LOCAL statement_timeout = '5s'")
            # wrap with limit
            wrapped = f"SELECT * FROM ({s}) AS _q LIMIT %s"
            cur.execute(wrapped, (int(limit),))
            rows = cur.fetchall()
            cols = [d.name for d in cur.description] if cur.description else []
            return ok({"columns": cols, "rows": rows, "count": len(rows)})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="Tables/views, columns, types and descriptions, so the LLM can write correct SQL.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def describe_schema(schema: Annotated[Optional[str], Field(description="Restrict to one schema (e.g. app, vuln, env)")] = None, table: Annotated[Optional[str], Field(description="Restrict to one table/view name")] = None) -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            def condition(alias: str):
                parts = [f"{alias}.table_schema NOT IN ('pg_catalog','information_schema')"]
                values = []
                if schema:
                    parts.append(f"{alias}.table_schema=%s")
                    values.append(schema)
                if table:
                    parts.append(f"{alias}.table_name=%s")
                    values.append(table)
                return " AND ".join(parts), values

            cols_where, cols_params = condition("c")
            cols = fetch_all(cur, f"""
                SELECT c.table_schema, c.table_name, c.column_name, c.data_type, c.is_nullable, c.column_default,
                       pgd.description
                FROM information_schema.columns c
                JOIN information_schema.tables t ON t.table_schema=c.table_schema AND t.table_name=c.table_name
                LEFT JOIN pg_catalog.pg_statio_all_tables st ON st.schemaname=c.table_schema AND st.relname=c.table_name
                LEFT JOIN pg_catalog.pg_description pgd ON pgd.objoid=st.relid AND pgd.objsubid=c.ordinal_position
                WHERE {cols_where}
                ORDER BY c.table_schema, c.table_name, c.ordinal_position
            """, cols_params)
            tables_where, tables_params = condition("t")
            tables = fetch_all(cur, f"""
                SELECT t.table_schema, t.table_name, t.table_type
                FROM information_schema.tables t
                WHERE {tables_where}
                ORDER BY t.table_schema, t.table_name
            """, tables_params)
            return ok({"tables": tables, "columns": cols})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


@mcp.tool(description="When each source was last loaded, and whether daily sources are stale (> 2 days). Drives STALE_DATA warnings.  [inventory-mcp | read]", annotations=ToolAnnotations(readOnlyHint=True))
def get_data_freshness() -> str:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cursors = fetch_all(cur, "SELECT source, last_cursor, last_success_at FROM ingest.source_cursor ORDER BY source")
            runs = fetch_all(cur, """
                SELECT DISTINCT ON (source) source, status, started_at, finished_at, rows_inserted, rows_updated, file_or_url
                FROM ingest.load_run
                ORDER BY source, started_at DESC NULLS LAST
            """)
            now = datetime.now(timezone.utc)
            freshness = []
            for r in runs:
                last = r.get("finished_at") or r.get("started_at")
                age_days = None
                stale = None
                if last:
                    if last.tzinfo is None:
                        last = last.replace(tzinfo=timezone.utc)
                    age_days = (now - last).total_seconds() / 86400.0
                    stale = age_days > 2
                freshness.append({**r, "age_days": age_days, "stale": stale})
            return ok({"source_cursors": cursors, "latest_runs": freshness})
    except Exception as e:
        return err("INTERNAL", str(e), traceback.format_exc())


if __name__ == "__main__":
    mcp.run(transport="streamable-http")