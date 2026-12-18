# Product onboarding

Add a new product, its CIs, and its technology versions to the CVE inventory (`env.*`)
so the engine can detect CVE exposure for it.

The tool reads the **live database first** and reconciles names against what already exists
(so `Redies` is corrected to the canonical `redis` instead of creating a duplicate), follows
the existing CI naming convention `<envcode>-<role>-NN`, resolves each server technology to a
CPE and each library to an OSV ecosystem, and writes **inserts/upserts only** — it never
deletes or rewrites other rows, and re-running the same spec changes nothing (idempotent).

## Requirements
- Python 3 with `psycopg` (v3). `pip install "psycopg[binary]"` if needed.
- A reachable database built from this project's schema (`env.*`, `vuln.*`).
- Read-only role is enough for `--list-*` and `--dry-run`; **`--apply` needs a write role.**

## Connection
Built-in defaults live in the `DB_DEFAULTS` block at the top of `onboard_product.py`
(host/port/dbname + a **read-only** user), so the tool runs with **no env vars and no flags**
for `--list-*` and `--dry-run`. Precedence: **CLI flags > environment variables > DB_DEFAULTS**.

For `--apply` you need a **write** role — override the user/password on the command line:
```bash
python3 onboard_product.py --spec product.json --apply --user <writer> --password-env PGPASSWORD
# PGPASSWORD read from the environment; or edit DB_DEFAULTS to a writer once.
```
Env vars `PGHOST/PGPORT/PGDATABASE/PGUSER` and `PGPASSWORD` also override the defaults if set.

## Flow
```bash
# 0. See existing names so you reuse them (avoid duplicates / typos)
python3 onboard_product.py --list-products
python3 onboard_product.py --list-cis --role redis
python3 onboard_product.py --list-tech --like postgres

# 1. Write a spec  (see sample_product.json)

# 2. Dry-run (default): reconciles + resolves, writes NOTHING
python3 onboard_product.py --spec sample_product.json

# 3. Fix any UNRESOLVED technology (add "cpe":"vendor:product"), re-run dry-run

# 4. Apply (commits), optionally run matching afterwards
python3 onboard_product.py --spec sample_product.json --apply
python3 onboard_product.py --spec sample_product.json --apply --match   # needs psql on PATH
#   (or run matching yourself:  psql ... -f match.sql   # self-contained, in this folder)

# 5. Verify
#   SELECT a.name, s.product_raw, s.version_raw, s.cpe23
#   FROM env.asset a JOIN env.software_install s ON s.asset_id=a.asset_id
#   WHERE a.product_id=(SELECT product_id FROM env.product WHERE product_code='payments');
```

## Spec format (JSON)
```jsonc
{
  "product": { "code": "payments", "name": "Payments Service", "type": "product",
               "owner_team": "billing-team", "criticality": 5, "customer_facing": true,
               "slo_availability": 99.95, "max_change_downtime": "0 minutes",
               "change_freeze": "Month-end billing run", "data_classification": "confidential",
               "compliance": ["SOC2","PCI-DSS"] },
  "environments": "all",            // "all" | "prod" | "nonprod" | ["prd-use1","stg-use1",...]
  "cis": [
    { "name": "pay-db", "kind": "db", "count": 1,         // -> <envcode>-pay-db-01 per environment
      "technologies": [ {"name":"postgresql","version":"15.4"} ] },   // server tech -> cpe (auto:cpe)

    { "name": "pay-cache", "kind": "middleware", "reuse_existing": true,  // link to existing redis CIs
      "technologies": [ {"name":"redis","version":"7.2"} ] },

    { "name": "pay-app", "kind": "app", "internet_facing": true,     // libraries -> container image + SBOM
      "libraries": [ {"ecosystem":"composer","name":"laravel/framework","version":"10.48.0"},
                     {"ecosystem":"npm","name":"axios","version":"1.6.0"} ] }   // auto:osv-pkg
  ]
}
```

### Fields
- **product** — upserted into `env.product` on `product_code` (stable key). A name close to an
  existing product triggers a duplicate warning.
- **environments** — `all` = `prd-use1, prd-euw1, stg-use1, qa-use1, dev-use1`. VMs are created in
  every chosen environment; container images only in prod/staging (as in the rest of the estate).
- **cis[].name** — the CI role token; reconciled against existing roles (typo → canonical, with a warning).
- **cis[].kind** — `db | middleware | cache | web | app | runtime` (sets the network zone and relationships).
- **cis[].count** — VMs per environment (default 1); names `<envcode>-<role>-01..0N`.
- **cis[].reuse_existing** — don't create new CIs; link the product to existing CIs of that role
  (e.g. a shared `redis`). Warns if none exist.
- **technologies[]** — server software. `{name, version, [cpe:"vendor:product"], [vendor]}`.
  Resolved to a CPE via `env.product_alias` → built-in map → `vuln.cve_cpe_match`. Unresolved → report & fix.
- **libraries[]** — app dependencies. `{ecosystem, name, version}` → an SBOM on the CI, matched by `auto:osv-pkg`.

## Safety
- `--dry-run` is the default and writes nothing; `--apply` is explicit.
- `--apply` refuses to run while any technology is UNRESOLVED.
- All writes are in one transaction, insert/upsert only, and idempotent.
- An audit row is written to `ingest.load_run` (`source='onboarding'`).