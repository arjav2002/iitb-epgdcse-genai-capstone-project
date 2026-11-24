"""Pin the version of the data that the evaluation cases depend on.

    .venv\\Scripts\\python scripts\\data_version.py            # write cases/data-version.json
    .venv\\Scripts\\python scripts\\data_version.py --check    # exit 1 if the data changed

Each table gets a row count and an MD5 of its rows. The MD5 does not depend on row order.
The version is a short hash of all table hashes. Each case records the version that its
expected values came from. If `--check` fails, check the facts of all cases again.

The script uses the same `DB_*` settings as the MCP servers."""

import argparse
import hashlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import psycopg
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "cases" / "data-version.json"

# The tables and views that feed the outputs of the tools that the cases use.
# For app.knowledge_chunk, only the text counts. A new embedding model must not change the version.
SOURCES = {
    "env.asset": "select * from env.asset",
    "env.asset_relationship": "select * from env.asset_relationship",
    "env.product": "select * from env.product",
    "env.product_alias": "select * from env.product_alias",
    "env.repository": "select * from env.repository",
    "env.sbom": "select * from env.sbom",
    "env.sbom_component": "select * from env.sbom_component",
    "env.software_install": "select * from env.software_install",
    "env.planted_case": "select * from env.planted_case",
    "app.exposure_finding": "select * from app.exposure_finding",
    "app.governance_rule": "select * from app.governance_rule",
    "app.cve_test_case": "select * from app.cve_test_case",
    "app.v_cve_risk": "select * from app.v_cve_risk",
    "app.knowledge_chunk": (
        "select source_type, source_id, chunk_index, content from app.knowledge_chunk"
    ),
}


def connect():
    return psycopg.connect(
        host=os.getenv("DB_HOST", "localhost"),
        port=int(os.getenv("DB_PORT", "1465")),
        dbname=os.getenv("DB_NAME", "cve_datastore"),
        user=os.getenv("DB_USER", "readonly"),
        password=os.getenv("DB_PASS", "readonly"),
    )


def fingerprint(cur, query: str) -> dict:
    cur.execute(
        f"select count(*), md5(coalesce(string_agg(h, '' order by h), ''))"
        f" from (select md5(t::text) h from ({query}) t) x"
    )
    rows, digest = cur.fetchone()
    return {"rows": rows, "md5": digest}


def snapshot() -> dict:
    with connect() as conn, conn.cursor() as cur:
        cur.execute("set transaction read only")
        tables = {name: fingerprint(cur, query) for name, query in SOURCES.items()}
    joined = "".join(f"{name}:{t['md5']}" for name, t in sorted(tables.items()))
    return {
        "version": hashlib.sha256(joined.encode()).hexdigest()[:12],
        "taken_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "database": os.getenv("DB_NAME", "cve_datastore"),
        "tables": tables,
    }


def differences(old: dict, new: dict) -> list[str]:
    """The names of the tables whose rows changed, were added, or were removed."""
    a, b = old.get("tables", {}), new.get("tables", {})
    return sorted(name for name in a.keys() | b.keys() if a.get(name) != b.get(name))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare with the saved version")
    args = parser.parse_args(argv)
    load_dotenv(ROOT / ".env")
    current = snapshot()
    if args.check:
        saved = json.loads(OUT.read_text(encoding="utf-8"))
        changed = differences(saved, current)
        if changed:
            print(f"data changed: {saved['version']} -> {current['version']}: {', '.join(changed)}")
            return 1
        print(f"data unchanged: {saved['version']}")
        return 0
    OUT.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
    print(f"data version {current['version']} written to {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
