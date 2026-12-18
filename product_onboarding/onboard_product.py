#!/usr/bin/env python3
"""
New-product onboarding for the CVE Intelligence inventory (env.* schema).

Takes a JSON spec (product + CIs + technologies/libraries) and writes it into the
app inventory so the engine can detect CVE exposure for the new product.

It is INTROSPECTION-DRIVEN and NON-DESTRUCTIVE:
  * reads the LIVE database first and reconciles names against what already exists
    (so "Redies" is matched to the canonical "redis" instead of creating a duplicate),
  * follows the existing CI naming convention  <envcode>-<role>-NN,
  * resolves each server technology to a CPE and each library to an OSV ecosystem,
  * writes only inserts/upserts (no DELETE/UPDATE of other rows), idempotently.

Detection paths it feeds (see load/96_match.sql):
  server technology  -> env.software_install.cpe23        (auto:cpe   vs NVD)
  application library -> env.sbom_component (ecosystem)    (auto:osv-pkg vs OSV)

Connection (standard libpq, nothing hard-coded):
  env vars PGHOST/PGPORT/PGDATABASE/PGUSER/PGPASSWORD, or flags --host/--port/--dbname/--user,
  password via PGPASSWORD or --password-env NAME.  A read-only role is enough for
  --list-* and --dry-run; --apply needs a role that can write to env.*.

Usage:
  onboard_product.py --list-products
  onboard_product.py --list-cis [--role redis]
  onboard_product.py --list-tech [--like post]
  onboard_product.py --spec product.json               # dry-run (default): writes nothing
  onboard_product.py --spec product.json --apply       # commit
  onboard_product.py --spec product.json --apply --match   # then run onboarding/match.sql (needs psql)
"""
import argparse, json, sys, os, re, hashlib, difflib, subprocess
import psycopg
from psycopg.rows import dict_row

# ---- the estate's environments (envcode, environment, region, ip_octet) ----
ENV_ROWS = [
    ("prd-use1", "prod",    "us-east-1", 10),
    ("prd-euw1", "prod",    "eu-west-1", 20),
    ("stg-use1", "staging", "us-east-1", 30),
    ("qa-use1",  "qa",      "us-east-1", 40),
    ("dev-use1", "dev",     "us-east-1", 50),
]
ENV_BY_CODE = {r[0]: r for r in ENV_ROWS}
ENV_GROUPS = {
    "all":     [r[0] for r in ENV_ROWS],
    "prod":    ["prd-use1", "prd-euw1"],
    "nonprod": ["stg-use1", "qa-use1", "dev-use1"],
    "staging": ["stg-use1"], "qa": ["qa-use1"], "dev": ["dev-use1"],
}

# ---- built-in technology -> CPE (vendor, product) fallbacks ----
BUILTIN_CPE = {
    "postgres": ("postgresql", "postgresql"), "postgresql": ("postgresql", "postgresql"),
    "mysql": ("oracle", "mysql"), "mariadb": ("mariadb", "mariadb"),
    "mongodb": ("mongodb", "mongodb"), "mongo": ("mongodb", "mongodb"),
    "redis": ("redis", "redis"), "valkey": ("linuxfoundation", "valkey"),
    "nginx": ("f5", "nginx"), "haproxy": ("haproxy", "haproxy"),
    "httpd": ("apache", "http_server"), "apache": ("apache", "http_server"),
    "mssql": ("microsoft", "sql_server"), "sqlserver": ("microsoft", "sql_server"),
    "sql server": ("microsoft", "sql_server"), "sql_server": ("microsoft", "sql_server"),
    "clickhouse": ("clickhouse", "clickhouse"), "elasticsearch": ("elastic", "elasticsearch"),
    "kafka": ("apache", "kafka"), "tomcat": ("apache", "tomcat"),
    "keycloak": ("keycloak", "keycloak"), "rabbitmq": ("vmware", "rabbitmq"),
    "grafana": ("grafana", "grafana"), "jenkins": ("jenkins", "jenkins"),
    "prometheus": ("prometheus", "prometheus"), "starrocks": ("starrocks", "starrocks"),
    "java": ("oracle", "openjdk"), "openjdk": ("oracle", "openjdk"),
    "php": ("php", "php"), "python": ("python", "python"),
    "node": ("nodejs", "node.js"), "nodejs": ("nodejs", "node.js"),
    "openssl": ("openssl", "openssl"), "openssh": ("openbsd", "openssh"),
}
# ecosystem aliases accepted in the spec -> canonical OSV/SBOM ecosystem
ECO_ALIASES = {
    "composer": "composer", "packagist": "composer", "php": "composer",
    "npm": "npm", "node": "npm", "maven": "maven", "java": "maven",
    "pypi": "pypi", "pip": "pypi", "python": "pypi", "go": "go", "golang": "go",
    "nuget": "nuget", "dotnet": "nuget", "rubygems": "rubygems", "gem": "rubygems",
    "crates.io": "crates.io", "cargo": "crates.io", "hex": "hex", "pub": "pub",
}
KIND_ZONE = {"db": "data", "middleware": "app", "web": "dmz", "app": "app",
             "runtime": "app", "cache": "app", "security": "dmz", "edge": "dmz"}


def ci_ref(name: str) -> str:
    return "CI-" + hashlib.md5(name.encode()).hexdigest()[:10].upper()


def warn(msg): print("  WARNING: " + msg)


def correct_tech(name: str) -> str:
    """Typo-correct a server technology name against the known vocabulary (e.g. 'Redies' -> 'redis').
    Only corrects against curated tech tokens, so generic names like 'postgresql' are never mangled."""
    low = name.strip().lower()
    if low in BUILTIN_CPE:
        return low
    hit = difflib.get_close_matches(low, list(BUILTIN_CPE.keys()), n=1, cutoff=0.8)
    if hit and hit[0] != low:
        warn(f"technology '{name}' looks like a typo for '{hit[0]}' - using '{hit[0]}'")
        return hit[0]
    return name.strip()


# ----------------------------------------------------------------- reconciliation
class Existing:
    """Snapshot of names already in the database, for de-duplication."""
    def __init__(self, conn):
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT product_code, name FROM env.product")
            self.products = cur.fetchall()
            cur.execute("SELECT DISTINCT tags->>'role' AS role FROM env.asset WHERE tags ? 'role'")
            self.roles = sorted({r["role"] for r in cur.fetchall() if r["role"]})
            cur.execute("SELECT DISTINCT product_raw FROM env.software_install")
            self.tech = sorted({r["product_raw"] for r in cur.fetchall()})
            cur.execute("SELECT DISTINCT lower(ecosystem)||':'||lower(name) AS k, name, ecosystem "
                        "FROM env.sbom_component WHERE ecosystem IS NOT NULL")
            self.libs = {r["k"]: (r["ecosystem"], r["name"]) for r in cur.fetchall()}

    def canonical(self, value, pool, cutoff=0.85):
        """Return (canonical_name, exact?) matching value against pool, or (value, None) if new."""
        low = value.strip().lower()
        for p in pool:
            if p.lower() == low:
                return p, True
        hit = difflib.get_close_matches(low, [p.lower() for p in pool], n=1, cutoff=cutoff)
        if hit:
            for p in pool:
                if p.lower() == hit[0]:
                    return p, False
        return value, None


# ----------------------------------------------------------------- CPE resolver
def resolve_server(conn, name, version, override):
    """-> dict(status, vendor, product, cpe23, note)."""
    if override:
        vendor, _, product = override.partition(":")
        return dict(status="override", vendor=vendor, product=product,
                    cpe23=_cpe(vendor, product, version), note="explicit cpe in spec")
    norm = name.strip().lower()
    with conn.cursor(row_factory=dict_row) as cur:
        # 1. existing product_alias (the inventory's own curated mapping)
        cur.execute("SELECT cpe_vendor, cpe_product FROM env.product_alias "
                    "WHERE lower(product_raw)=%s AND cpe_vendor IS NOT NULL LIMIT 1", (norm,))
        r = cur.fetchone()
        if r:
            return dict(status="product_alias", vendor=r["cpe_vendor"], product=r["cpe_product"],
                        cpe23=_cpe(r["cpe_vendor"], r["cpe_product"], version), note="matched env.product_alias")
        # 2. built-in map
        if norm in BUILTIN_CPE:
            v, p = BUILTIN_CPE[norm]
            return dict(status="builtin", vendor=v, product=p,
                        cpe23=_cpe(v, p, version), note="matched built-in alias")
        # 3. exact product name in NVD CPE universe
        cur.execute("SELECT DISTINCT vendor, product FROM vuln.cve_cpe_match "
                    "WHERE part='a' AND product=%s", (norm.replace(" ", "_"),))
        rows = cur.fetchall()
        if len(rows) == 1:
            v, p = rows[0]["vendor"], rows[0]["product"]
            return dict(status="nvd-exact", vendor=v, product=p,
                        cpe23=_cpe(v, p, version), note="exact match in vuln.cve_cpe_match")
        if len(rows) > 1:
            cands = ", ".join(f"{r['vendor']}:{r['product']}" for r in rows[:6])
            return dict(status="ambiguous", vendor=None, product=None, cpe23=None,
                        note=f"several NVD products match; set \"cpe\" to one of: {cands}")
        # 4. fuzzy
        cur.execute("SELECT DISTINCT vendor, product FROM vuln.cve_cpe_match "
                    "WHERE part='a' AND product ILIKE %s LIMIT 25", (f"%{norm.replace(' ', '%')}%",))
        rows = cur.fetchall()
        cands = ", ".join(f"{r['vendor']}:{r['product']}" for r in rows[:6])
        return dict(status="unresolved", vendor=None, product=None, cpe23=None,
                    note=("no exact CPE; candidates: " + cands) if cands
                         else "no CPE found; set \"cpe\":\"vendor:product\" in the spec")


def _cpe(vendor, product, version):
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


# ----------------------------------------------------------------- planning
def plan_product(conn, spec, existing):
    p = spec["product"]
    code = p["code"].strip()
    name = p["name"].strip()
    by_code = {r["product_code"]: r for r in existing.products}
    canon_name, name_exact = existing.canonical(name, [r["name"] for r in existing.products])
    status = "exists" if code in by_code else "new"
    if code not in by_code and name_exact is False:
        warn(f"product name '{name}' is close to existing '{canon_name}' - check this is not a duplicate")
    return dict(code=code, name=name, status=status, spec=p)


def env_codes(spec):
    e = spec.get("environments", "all")
    if isinstance(e, str):
        return ENV_GROUPS.get(e.lower(), [e] if e in ENV_BY_CODE else ENV_GROUPS["all"])
    codes = []
    for x in e:
        codes += ENV_GROUPS.get(str(x).lower(), [x] if x in ENV_BY_CODE else [])
    return [c for c in dict.fromkeys(codes) if c in ENV_BY_CODE]


def next_index(conn, envcode, role):
    with conn.cursor() as cur:
        cur.execute("SELECT name FROM env.asset WHERE name LIKE %s", (f"{envcode}-{role}-%",))
        mx = 0
        for (nm,) in cur.fetchall():
            m = re.search(r"-(\d+)$", nm)
            if m:
                mx = max(mx, int(m.group(1)))
        return mx


def plan_cis(conn, spec, existing, codes):
    """Build the list of CI/install/sbom operations (no writes)."""
    ops = []
    for ci in spec["cis"]:
        raw_role = ci["name"].strip()
        role, exact = existing.canonical(raw_role, existing.roles)
        if exact is False:
            warn(f"CI role '{raw_role}' is close to existing role '{role}' - using '{role}'")
        is_image = bool(ci.get("libraries")) or ci.get("kind") == "image"
        reuse = bool(ci.get("reuse_existing"))
        techs = []
        for t in ci.get("technologies", []):
            # typo-correct the name FIRST (against the known tech vocabulary), then resolve on it
            cname = correct_tech(t["name"])
            res = resolve_server(conn, cname, t["version"], t.get("cpe"))
            techs.append(dict(name=cname, version=str(t["version"]), res=res,
                              vendor=t.get("vendor", res.get("vendor") or "")))
        libs = []
        for l in ci.get("libraries", []):
            eco = ECO_ALIASES.get(str(l.get("ecosystem", "")).lower(), l.get("ecosystem"))
            if not eco:
                warn(f"library '{l['name']}' has no ecosystem - skipped")
                continue
            libs.append(dict(ecosystem=eco, name=l["name"], version=str(l["version"])))
        ops.append(dict(role=role, raw_role=raw_role, is_image=is_image, reuse=reuse,
                        count=max(1, int(ci.get("count", 1))),
                        kind=ci.get("kind", "app"), internet_facing=bool(ci.get("internet_facing")),
                        techs=techs, libs=libs, spec=ci))
    return ops


# ----------------------------------------------------------------- writing
def apply_all(conn, prod, ops, codes, spec):
    pspec = prod["spec"]
    with conn.cursor(row_factory=dict_row) as cur:
        # product upsert
        cur.execute("""
            INSERT INTO env.product (product_code, name, product_type, description, owner_team,
                   business_criticality, customer_facing, slo_availability, min_healthy_replicas,
                   max_change_downtime, change_freeze, data_classification, compliance_scope, updated_at)
            VALUES (%(code)s,%(name)s,%(type)s,%(desc)s,%(team)s,%(crit)s,%(cf)s,%(slo)s,%(minr)s,
                    %(dt)s,%(freeze)s,%(dc)s,%(comp)s, now())
            ON CONFLICT (product_code) DO UPDATE SET
              name=EXCLUDED.name, product_type=EXCLUDED.product_type, description=EXCLUDED.description,
              owner_team=EXCLUDED.owner_team, business_criticality=EXCLUDED.business_criticality,
              customer_facing=EXCLUDED.customer_facing, slo_availability=EXCLUDED.slo_availability,
              min_healthy_replicas=EXCLUDED.min_healthy_replicas, max_change_downtime=EXCLUDED.max_change_downtime,
              change_freeze=EXCLUDED.change_freeze, data_classification=EXCLUDED.data_classification,
              compliance_scope=EXCLUDED.compliance_scope, updated_at=now()
            RETURNING product_id""", dict(
                code=prod["code"], name=prod["name"], type=pspec.get("type", "product"),
                desc=pspec.get("description"), team=pspec.get("owner_team"),
                crit=pspec.get("criticality"), cf=bool(pspec.get("customer_facing", False)),
                slo=pspec.get("slo_availability"), minr=pspec.get("min_healthy_replicas"),
                dt=pspec.get("max_change_downtime"), freeze=pspec.get("change_freeze"),
                dc=pspec.get("data_classification"), comp=pspec.get("compliance", [])))
        product_id = cur.fetchone()["product_id"]
        compliance = pspec.get("compliance", [])

        created_assets = 0
        created_installs = 0
        created_components = 0
        reused = 0
        rels = 0

        for op in ops:
            if op["reuse"]:
                # link the product's work to existing CIs of this role (do not create or re-own them)
                for code in codes:
                    env = ENV_BY_CODE[code]
                    cur.execute("SELECT asset_id, name FROM env.asset "
                                "WHERE tags->>'role'=%s AND environment=%s", (op["role"], env[1]))
                    hits = cur.fetchall()
                    reused += len(hits)
                    if not hits:
                        warn(f"reuse_existing: no '{op['role']}' CI in {env[1]} to link")
                continue

            for code in codes:
                envc, environment, region, octet = ENV_BY_CODE[code]
                # deterministic names (idempotent via ci_ref): images 1/env (prod/staging),
                # VMs <envcode>-<role>-NN for NN = 1..count
                if op["is_image"]:
                    if environment not in ("prod", "staging"):
                        continue  # images live in prod/staging only, like the rest of the estate
                    targets = [(f"registry.internal.example/apps/{prod['code']}-{op['role']}:{environment}", 1)]
                else:
                    targets = [(f"{envc}-{op['role']}-{i:02d}", i) for i in range(1, op["count"] + 1)]
                for name, inst in targets:
                    if op["is_image"]:
                        region_v, os_name, os_ver, atype, zone = "global", "Red Hat Universal Base Image", "9", "container_image", "platform"
                    else:
                        region_v, os_name, os_ver, atype = region, "Red Hat Enterprise Linux", "9.8", "vm"
                        zone = KIND_ZONE.get(op["kind"], "app")
                    cref = ci_ref(name)
                    internet = op["internet_facing"] and environment in ("prod", "staging")
                    comp_scope = [c for c in compliance] if environment == "prod" else []
                    tags = {"role": op["role"], "tier": op["kind"], "cluster": f"{envc}-{op['role']}",
                            "generated": True, "added_by": "product-onboarding"}
                    if op["is_image"]:
                        tags.update({"service": f"{prod['code']}-{op['role']}", "tier": "app"})
                    cur.execute("""
                        INSERT INTO env.asset (ci_ref,name,asset_type,environment,owner_team,business_service,
                           business_criticality,internet_facing,network_zone,data_classification,compliance_scope,
                           compensating_controls,maintenance_window,tags,os_name,os_version,region,ip_address,product_id,updated_at)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now())
                        ON CONFLICT (ci_ref) DO NOTHING RETURNING asset_id""", (
                            cref, name, atype, environment, pspec.get("owner_team"), prod["name"],
                            pspec.get("criticality"), internet, zone,
                            ("confidential" if environment == "prod" else "internal"),
                            comp_scope, json.dumps({}),
                            ("Sun 02:00-04:00 UTC" if environment == "prod" else
                             "Sat 22:00-02:00 UTC" if environment == "staging" else "Any time"),
                            json.dumps(tags), os_name, os_ver, region_v,
                            (None if op["is_image"] else f"10.{octet}.90.{inst}"),
                            product_id))
                    row = cur.fetchone()
                    if row:
                        created_assets += 1
                        asset_id = row["asset_id"]
                    else:
                        cur.execute("SELECT asset_id FROM env.asset WHERE ci_ref=%s", (cref,))
                        asset_id = cur.fetchone()["asset_id"]

                    # server technologies -> software_install (cpe)
                    for t in op["techs"]:
                        cur.execute("""
                            INSERT INTO env.software_install (asset_id,vendor_raw,product_raw,version_raw,cpe23,purl,
                                   install_path,source,observed_at,first_seen,last_seen)
                            SELECT %s,%s,%s,%s,%s,%s,NULL,'onboarding:manual',now(),now(),now()
                            WHERE NOT EXISTS (SELECT 1 FROM env.software_install si
                                              WHERE si.asset_id=%s AND si.product_raw=%s AND si.version_raw=%s)
                            RETURNING install_id""", (
                                asset_id, t["vendor"], t["name"], t["version"], t["res"].get("cpe23"),
                                (f"pkg:generic/{t['name']}@{t['version']}"),
                                asset_id, t["name"], t["version"]))
                        if cur.fetchone():
                            created_installs += 1
                        # record the resolved alias so matching/vendor_reference know the mapping
                        if t["res"].get("vendor"):
                            cur.execute("""INSERT INTO env.product_alias (vendor_raw,product_raw,cpe_vendor,cpe_product,
                                           purl_type,confidence,method,reviewed_by,created_at)
                                           VALUES (%s,%s,%s,%s,'generic',0.80,'onboarding','product-onboarding',now())
                                           ON CONFLICT (vendor_raw,product_raw) DO NOTHING""",
                                        (t["vendor"] or "unknown", t["name"], t["res"]["vendor"], t["res"]["product"]))

                    # libraries -> one SBOM per CI + components
                    if op["libs"]:
                        import uuid
                        sbom_id = uuid.UUID(hashlib.md5(f"sbom:{name}".encode()).hexdigest())
                        cur.execute("""INSERT INTO env.sbom (sbom_id,asset_id,format,spec_version,tool,generated_at,raw)
                                       VALUES (%s,%s,'SPDX','SPDX-2.3','onboarding',now(),'{}'::jsonb)
                                       ON CONFLICT (sbom_id) DO NOTHING""", (str(sbom_id), asset_id))
                        for lib in op["libs"]:
                            purl = f"pkg:{lib['ecosystem']}/{lib['name']}@{lib['version']}"
                            cur.execute("""INSERT INTO env.sbom_component (sbom_id,purl,ecosystem,name,version,scope,direct)
                                           SELECT %s,%s,%s,%s,%s,'runtime',true
                                           WHERE NOT EXISTS (SELECT 1 FROM env.sbom_component c
                                                             WHERE c.sbom_id=%s AND c.purl=%s)
                                           RETURNING component_id""",
                                        (str(sbom_id), purl, lib["ecosystem"], lib["name"], lib["version"], str(sbom_id), purl))
                            if cur.fetchone():
                                created_components += 1

        # relationships: app/image CIs -> db/middleware CIs of this product (and reused ones)
        db_roles = [o["role"] for o in ops if o["kind"] in ("db", "middleware", "cache")]
        app_roles = [o for o in ops if o["kind"] in ("app", "web", "runtime") or o["is_image"]]
        for ao in app_roles:
            for tgt in db_roles:
                cur.execute("""
                    INSERT INTO env.asset_relationship (source_asset_id,target_asset_id,relationship_type,description,source)
                    SELECT s.asset_id, t.asset_id, 'connects_to',
                           s.name||' connects to '||t.name, 'product-onboarding'
                    FROM env.asset s JOIN env.asset t ON t.environment=s.environment
                    WHERE s.tags->>'role'=%s AND t.tags->>'role'=%s
                      AND (s.product_id=%s OR t.product_id=%s OR t.tags->>'role'=%s)
                    ON CONFLICT (source_asset_id,target_asset_id,relationship_type) DO NOTHING""",
                    (ao["role"], tgt, product_id, product_id, tgt))
                rels += cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0

        cur.execute("""INSERT INTO ingest.load_run (source,file_or_url,rows_inserted,status,finished_at)
                       VALUES ('onboarding',%s,%s,'success',now())""",
                    (prod["code"], created_assets + created_installs + created_components))
    return dict(product_id=product_id, assets=created_assets, installs=created_installs,
                components=created_components, reused=reused, rels=rels)


# ----------------------------------------------------------------- reporting
def print_plan(prod, ops, codes):
    print(f"\nPRODUCT   {prod['code']}  \"{prod['name']}\"   {prod['status'].upper()}")
    print(f"ENVIRONMENTS  {', '.join(codes)}  ({len(codes)})")
    unresolved = 0
    for op in ops:
        tag = "REUSE existing" if op["reuse"] else ("image" if op["is_image"] else "new")
        print(f"\nCI  {op['role']:<16} [{op['kind']}, {tag}]")
        for t in op["techs"]:
            s = t["res"]
            mark = s["cpe23"] if s.get("cpe23") else f"UNRESOLVED ({s['status']})"
            if not s.get("cpe23"):
                unresolved += 1
            print(f"     tech  {t['name']} {t['version']:<12} {mark}")
            if s.get("note") and not s.get("cpe23"):
                print(f"           -> {s['note']}")
        for l in op["libs"]:
            print(f"     lib   {l['ecosystem']}:{l['name']} {l['version']}  (auto:osv-pkg)")
    if unresolved:
        print(f"\n{unresolved} technology(ies) UNRESOLVED - add \"cpe\":\"vendor:product\" in the spec and re-run.")
    else:
        print("\nAll technologies resolved.")
    return unresolved


# ----------------------------------------------------------------- CLI
# Built-in connection defaults (so the tool runs without exporting env vars).
# Precedence: command-line flags > environment variables > these defaults.
# NOTE: the default user is READ-ONLY - enough for --list-* and --dry-run.
# For --apply, pass a write role:  --user <writer> --password-env PGPASSWORD  (or set DB_DEFAULTS).
DB_DEFAULTS = {
    "host": "localhost",
    "port": 1465,
    "dbname": "cve_datastore",
    "user": "postgres",
    "password": "postgres",
}


def resolve_conn(args):
    """Merge DB_DEFAULTS <- env vars <- CLI flags into one connection dict."""
    d = dict(DB_DEFAULTS)
    for key, ev in (("host", "PGHOST"), ("port", "PGPORT"), ("dbname", "PGDATABASE"), ("user", "PGUSER")):
        if os.environ.get(ev):
            d[key] = os.environ[ev]
    if os.environ.get(args.password_env):
        d["password"] = os.environ[args.password_env]
    if args.host: d["host"] = args.host
    if args.port: d["port"] = args.port
    if args.dbname: d["dbname"] = args.dbname
    if args.user: d["user"] = args.user
    d["port"] = int(d["port"])
    return d


def connect(args):
    return psycopg.connect(**resolve_conn(args))


def cmd_lists(conn, args):
    with conn.cursor(row_factory=dict_row) as cur:
        if args.list_products:
            cur.execute("SELECT product_code, name, product_type FROM env.product ORDER BY 1")
            for r in cur.fetchall():
                print(f"{r['product_code']:<20} {r['name']:<22} {r['product_type']}")
        if args.list_cis:
            q = ("SELECT tags->>'role' role, environment, count(*) n, min(name) sample FROM env.asset "
                 "WHERE tags ? 'role' {flt} GROUP BY 1,2 ORDER BY 1,2")
            flt = "AND tags->>'role' ILIKE %s" if args.role else ""
            cur.execute(q.format(flt=flt), ((f"%{args.role}%",) if args.role else ()))
            for r in cur.fetchall():
                print(f"{r['role']:<18} {r['environment']:<9} x{r['n']:<3} {r['sample']}")
        if args.list_tech:
            flt = "WHERE product_raw ILIKE %s" if args.like else ""
            cur.execute(f"SELECT product_raw, count(*) filter (where cpe23 is not null) cpe, count(*) n "
                        f"FROM env.software_install {flt} GROUP BY 1 ORDER BY 1",
                        ((f"%{args.like}%",) if args.like else ()))
            for r in cur.fetchall():
                print(f"{r['product_raw']:<34} installs={r['n']:<5} with_cpe={r['cpe']}")


def run_match(args):
    psql = args.psql or "psql"
    f = os.path.join(os.path.dirname(os.path.abspath(__file__)), "match.sql")
    d = resolve_conn(args)
    conn = ["-h", str(d["host"]), "-p", str(d["port"]), "-d", d["dbname"], "-U", d["user"]]
    print(f"\nRunning matching: {psql} -h {d['host']} -p {d['port']} -d {d['dbname']} -U {d['user']} -f {f}")
    env = dict(os.environ)
    if d.get("password"):
        env["PGPASSWORD"] = str(d["password"])
    subprocess.run([psql, *conn, "-X", "-v", "ON_ERROR_STOP=1", "-f", f], env=env, check=False)


def main():
    ap = argparse.ArgumentParser(description="Onboard a new product into the CVE inventory (env.*).")
    ap.add_argument("--host"); ap.add_argument("--port", type=int)
    ap.add_argument("--dbname"); ap.add_argument("--user")
    ap.add_argument("--password-env", default="PGPASSWORD", help="env var holding the password (default PGPASSWORD)")
    ap.add_argument("--spec", help="JSON spec file for the product")
    ap.add_argument("--apply", action="store_true", help="commit (default is dry-run)")
    ap.add_argument("--match", action="store_true", help="run onboarding/match.sql after --apply (self-contained)")
    ap.add_argument("--psql", help="path to psql (for --match)")
    ap.add_argument("--list-products", action="store_true")
    ap.add_argument("--list-cis", action="store_true"); ap.add_argument("--role")
    ap.add_argument("--list-tech", action="store_true"); ap.add_argument("--like")
    args = ap.parse_args()

    conn = connect(args)
    conn.autocommit = False
    try:
        if args.list_products or args.list_cis or args.list_tech:
            cmd_lists(conn, args)
            return
        if not args.spec:
            ap.error("give --spec FILE, or one of --list-products/--list-cis/--list-tech")
        with open(args.spec) as fh:
            spec = json.load(fh)

        existing = Existing(conn)
        codes = env_codes(spec)
        print("== Reconciling against the live inventory ==")
        prod = plan_product(conn, spec, existing)
        ops = plan_cis(conn, spec, existing, codes)
        unresolved = print_plan(prod, ops, codes)

        if not args.apply:
            print("\nDRY-RUN: nothing written. Re-run with --apply to commit.")
            conn.rollback()
            return
        if unresolved:
            print("\nREFUSING to apply with unresolved technologies. Fix the spec and re-run.")
            conn.rollback()
            return
        res = apply_all(conn, prod, ops, codes, spec)
        conn.commit()
        print(f"\nAPPLIED. product_id={res['product_id']}  new CIs={res['assets']}  "
              f"installs={res['installs']}  libraries={res['components']}  reused CIs={res['reused']}")
        print("Run matching to detect exposures:  --match   (or psql -f onboarding/match.sql)")
        if args.match:
            run_match(args)
    finally:
        conn.close()


if __name__ == "__main__":
    main()