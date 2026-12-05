"""Offline checks on the case files in `cases/`. No model or server runs.

Run them after you add a case: `pytest -q tests/test_cases.py`, or `capstone case check`."""

import json
from pathlib import Path

import pytest

from capstone import cases

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "cases"
WORKFLOW = json.loads((ROOT / "configs" / "cve.json").read_text("utf-8"))["workflow"]
TOOLS = cases.known_tools(ROOT / "MCP", WORKFLOW)
ALL = cases.read(CASES)


def test_only_the_split_folders_hold_cases():
    assert not list(CASES.glob("*.jsonl")), "put case files in cases/dev/ or cases/held_out/"
    for split in cases.SPLITS:
        assert list((CASES / split).glob("*.jsonl")), f"cases/{split}/ has no .jsonl file"


@pytest.mark.parametrize(("split", "where", "case", "error"), ALL, ids=[r[1] for r in ALL])
def test_case_is_well_formed(split, where, case, error):
    assert case is not None, f"{where}: {error}"
    assert cases.problems(case, split, TOOLS) == []


def test_case_ids_are_unique():
    seen: dict[str, str] = {}
    for _, where, case, _ in ALL:
        cid = (case or {}).get("case_id")
        assert cid not in seen, f"{cid} is in {seen.get(cid)} and {where}"
        seen[cid] = where


def test_no_family_is_in_both_splits():
    families = {
        split: {c["family"] for s, _, c, _ in ALL if s == split and c and c.get("family")}
        for split in cases.SPLITS
    }
    both = families["dev"] & families["held_out"]
    assert not both, f"keep each family on one side; these are in both: {sorted(both)}"


def test_the_tool_list_comes_from_the_mcp_files():
    tools = cases.mcp_tools(ROOT / "MCP")
    assert tools["get_cve"].server == "cve_mcp" and not tools["get_cve"].write
    assert tools["create_assessment_draft"].write and tools["set_finding_status"].write
    assert not tools["web_search"].write
    assert {"load_skill", "get_cve"} <= TOOLS


def test_a_wrong_tool_name_is_found():
    case = {
        "case_id": "x",
        "split": "dev",
        "question": "q",
        "expect": {"tools_called": ["find_exposure"], "action_tool": "get_cve"},
        "case_tools": [{"tool": "get_cvee", "args": {}}],
    }
    assert cases.problems(case, "dev", TOOLS) == [
        "expect.tools_called: unknown tool 'find_exposure' (see `capstone case tools`)",
        "case_tools: unknown tool 'get_cvee' (see `capstone case tools`)",
    ]


def test_add_writes_one_checked_line(tmp_path):
    (tmp_path / "dev").mkdir()
    (tmp_path / "dev" / "cases.jsonl").write_text(
        '{"case_id": "a", "family": "f", "split": "dev", "question": "q", "reference_answer": "r"}',
        "utf-8",
    )
    new = {"case_id": "b", "split": "held_out", "question": "q", "reference_answer": "r"}
    path = cases.add(new, tmp_path, TOOLS)
    assert path == tmp_path / "held_out" / "cases.jsonl"
    assert [json.loads(x) for x in path.read_text("utf-8").splitlines()] == [new]
    with pytest.raises(ValueError, match="b is already in"):
        cases.add(new, tmp_path, TOOLS)
    with pytest.raises(ValueError, match="family 'f' is in dev/"):
        cases.add({**new, "case_id": "c", "family": "f"}, tmp_path, TOOLS)
    with pytest.raises(ValueError, match="unknown tool"):
        cases.add({**new, "case_id": "d", "expect": {"tools_called": ["nope"]}}, tmp_path, TOOLS)
    assert cases.check_all(tmp_path, TOOLS) == []


def test_ask_builds_a_case_from_answers():
    answers = iter(
        ["IMP-1", "impact_blast", "", "n", "Which CIs?", "Two CIs.", "a; b", "", "", "", "", "", ""]
    )
    case = cases.ask(lambda _: next(answers))
    assert case == {
        "case_id": "IMP-1",
        "family": "impact_blast",
        "split": "held_out",
        "is_negative": False,
        "question": "Which CIs?",
        "reference_answer": "Two CIs.",
        "answer_key": {"required_points": ["a", "b"], "forbidden_points": []},
    }
    assert cases.problems(case, "held_out", TOOLS) == []
