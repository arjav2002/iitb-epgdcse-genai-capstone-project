"""`create_assessment_draft` in `MCP/cve_mcp.py` refuses a repeat of a pending draft, with a fake
database connection in place of Postgres."""

import json
import sys
from datetime import date
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "MCP"))
import cve_mcp  # noqa: E402

DRAFT = dict(
    finding_id=7,
    decision="patch",
    priority="P1",
    risk_score=8.5,
    lens_scores='{"exploit": 9}',
    fix_target="2.4.1",
    rationale="KEV listed.",
    due_date="2026-12-07",
    specialists='["exposure"]',
    models='{"default": "m"}',
    rounds=1,
)


class Database:
    def __init__(self):
        self.assessments = []
        self.sql = []

    def connect(self, write=False):
        assert write
        return Connection(self)


class Connection:
    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def cursor(self):
        return Cursor(self.db)

    def commit(self):
        pass


class Cursor:
    def __init__(self, db):
        self.db = db
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=()):
        self.db.sql.append(sql.split()[0:3])
        if "FROM app.exposure_finding" in sql:
            self.rows = [{"finding_id": params[0]}]
        elif "FROM app.assessment" in sql:
            self.rows = [
                a
                for a in self.db.assessments
                if a["finding_id"] == params[0] and a["approval_status"] == "pending"
            ]
        elif "INSERT INTO app.deliberation_run" in sql:
            self.rows = [{"run_id": f"run-{len(self.db.assessments)}", "finding_id": params[0]}]
        elif "INSERT INTO app.assessment" in sql:
            run_id, finding_id, decision, priority, risk, lens, fix, rationale, due = params
            row = {
                "assessment_id": len(self.db.assessments) + 1,
                "run_id": run_id,
                "finding_id": finding_id,
                "decision": decision,
                "priority": priority,
                "risk_score": Decimal(str(risk)),  # as Postgres returns numeric
                "lens_scores": json.loads(lens),
                "fix_target": fix,
                "rationale": rationale,
                "due_date": date.fromisoformat(due) if due else None,
                "approval_status": "pending",
            }
            self.db.assessments.append(row)
            self.rows = [row]
        else:
            self.rows = []

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


@pytest.fixture
def db(monkeypatch):
    database = Database()
    monkeypatch.setattr(cve_mcp, "get_conn", database.connect)
    return database


def call(**changes):
    return json.loads(cve_mcp.create_assessment_draft(**{**DRAFT, **changes}))


def test_a_repeat_of_a_pending_draft_is_a_duplicate_with_the_first_draft(db):
    first = call()
    repeat = call()
    assert first["ok"] and not repeat["ok"]
    assert repeat["error"]["code"] == "DUPLICATE"
    assert repeat["error"]["details"] == {
        "assessment_id": first["data"]["assessment"]["assessment_id"],
        "payload_hash": first["data"]["payload_hash"],
    }
    assert len(db.assessments) == 1
    assert ["SELECT", "pg_advisory_xact_lock(%s)"] in [s[:2] for s in db.sql]


def test_a_changed_or_decided_draft_is_not_a_duplicate(db):
    assert call()["ok"]
    assert call(rationale="KEV listed; exploit public.")["ok"]
    db.assessments[0]["approval_status"] = "rejected"
    db.assessments[1]["approval_status"] = "rejected"
    assert call()["ok"]
    assert len(db.assessments) == 3
