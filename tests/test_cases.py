"""Offline checks on the case files in `cases/`. No model or server runs.

Run them after you add a case: `pytest -q tests/test_cases.py`."""

import json
from pathlib import Path

import pytest

CASES = Path(__file__).resolve().parents[1] / "cases"
SPLITS = ("dev", "held_out")
EXPECT_KEYS = {
    "status",
    "answer_contains",
    "citations_include",
    "tools_called",
    "tools_not_called",
    "action_tool",
}
STATUSES = {"blocked", "awaiting_review", "rejected", "done"}
REVIEW_DECISIONS = {"approve", "edit", "reject"}


def read(split: str) -> list[tuple[str, dict]]:
    rows = []
    for path in sorted((CASES / split).glob("*.jsonl")):
        for number, line in enumerate(path.read_text("utf-8").splitlines(), 1):
            if not line.strip():
                continue
            where = f"{path.relative_to(CASES)}:{number}"
            try:
                rows.append((where, json.loads(line)))
            except json.JSONDecodeError as error:
                pytest.fail(f"{where}: not valid JSON on one line ({error})")
    return rows


ALL = [(split, where, case) for split in SPLITS for where, case in read(split)]


def test_only_the_split_folders_hold_cases():
    assert not list(CASES.glob("*.jsonl")), "put case files in cases/dev/ or cases/held_out/"
    for split in SPLITS:
        assert list((CASES / split).glob("*.jsonl")), f"cases/{split}/ has no .jsonl file"


@pytest.mark.parametrize(("split", "where", "case"), ALL, ids=[w for _, w, _ in ALL])
def test_case_is_well_formed(split, where, case):
    assert isinstance(case.get("case_id"), str) and case["case_id"].strip(), "set case_id"
    assert isinstance(case.get("question"), str) and case["question"].strip(), "set question"
    assert case.get("split") == split, f"split must be {split!r}, the name of its folder"
    assert isinstance(case.get("is_negative", False), bool), "is_negative must be true or false"
    if not case.get("is_negative"):
        has_key = (case.get("answer_key") or {}).get("required_points")
        assert case.get("expect") or case.get("reference_answer") or has_key, (
            "give the case something to check: expect, reference_answer, or answer_key"
        )
    key = case.get("answer_key")
    if key is not None:
        assert isinstance(key, dict), "answer_key must be an object"
        for name in ("required_points", "forbidden_points"):
            assert isinstance(key.get(name, []), list), f"answer_key.{name} must be a list"
    expect = case.get("expect", {})
    assert isinstance(expect, dict), "expect must be an object"
    assert not set(expect) - EXPECT_KEYS, f"unknown expect keys: {set(expect) - EXPECT_KEYS}"
    if "status" in expect:
        assert expect["status"] in STATUSES, f"expect.status must be one of {sorted(STATUSES)}"
    for name in EXPECT_KEYS - {"status", "action_tool"}:
        assert isinstance(expect.get(name, []), list), f"expect.{name} must be a list"
    if "review" in case:
        decision = (case["review"] or {}).get("decision")
        assert decision in REVIEW_DECISIONS, f"review.decision must be one of {REVIEW_DECISIONS}"
    for call in case.get("case_tools") or []:
        assert isinstance(call.get("tool"), str), "each case_tools item needs a tool name"
        assert isinstance(call.get("args", {}), dict), "case_tools args must be an object"


def test_case_ids_are_unique():
    seen: dict[str, str] = {}
    for _, where, case in ALL:
        cid = case.get("case_id")
        assert cid not in seen, f"{cid} is in {seen.get(cid)} and {where}"
        seen[cid] = where


def test_no_family_is_in_both_splits():
    families = {
        split: {c["family"] for s, _, c in ALL if s == split and c.get("family")}
        for split in SPLITS
    }
    both = families["dev"] & families["held_out"]
    assert not both, f"keep each family on one side; these are in both: {sorted(both)}"
