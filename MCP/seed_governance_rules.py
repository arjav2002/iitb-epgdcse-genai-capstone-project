#!/usr/bin/env python3
"""
Load governance_rules.json into app.governance_rule. check_policy evaluates these rows.

Rules in the file are inserted or updated and set active. Rules that are not in the file are
set inactive (not deleted, because app.assessment.veto_rule can refer to them).
Needs a database user that can write; the read-only server user cannot.

    DB_USER=<writer> DB_PASS=<password> python seed_governance_rules.py [rules.json]
"""
import json
import os
import sys
from pathlib import Path

import psycopg

DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = int(os.getenv("DB_PORT", "1465"))
DB_NAME = os.getenv("DB_NAME", "cve_datastore")
DB_USER = os.getenv("DB_USER", "readonly")
DB_PASS = os.getenv("DB_PASS", "readonly")

UPSERT = """
INSERT INTO app.governance_rule (rule_id, name, description, condition, effect, active)
VALUES (%(rule_id)s, %(name)s, %(description)s, %(condition)s::jsonb, %(effect)s, true)
ON CONFLICT (rule_id) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description,
    condition = EXCLUDED.condition, effect = EXCLUDED.effect, active = true
"""


def main(path: Path) -> None:
    rules = json.loads(path.read_text(encoding="utf-8"))["rules"]
    with psycopg.connect(host=DB_HOST, port=DB_PORT, dbname=DB_NAME, user=DB_USER, password=DB_PASS) as conn:
        with conn.cursor() as cur:
            for r in rules:
                cur.execute(UPSERT, {**r, "description": r.get("description"), "condition": json.dumps(r["condition"])})
            cur.execute("UPDATE app.governance_rule SET active = false WHERE NOT (rule_id = ANY(%s))",
                        ([r["rule_id"] for r in rules],))
            retired = cur.rowcount
    print(f"{len(rules)} rules active, {retired} retired")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("governance_rules.json"))
