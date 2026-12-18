import dataclasses
import json

import pytest
from conftest import LOOKUP, PLAN, Single, result
from langchain_core.tools import StructuredTool
from langgraph.types import Command

from capstone import runtime
from capstone.modules.cve_intelligence.policy import governance
from capstone.runtime import open_graph

RULE = "capstone.modules.cve_intelligence.policy:governance"
DRAFT = {"tool": "create_assessment_draft", "arguments": {"finding_id": 7, "decision": "patch"}}
READ = {"call": "run_readonly_sql", "args": {"sql": "SELECT cve_id FROM app.exposure_finding"}}
CITE = {"passage_id": "run_readonly_sql", "verbatim_quote": "CVE-2021-44228"}
"""The agent reads the finding, and cites the reply: an action needs evidence."""


class READER(Single):
    """The C1 test workflow, whose agent can read the finding."""

    AGENTS = {"researcher": dataclasses.replace(LOOKUP["researcher"], tools=("run_readonly_sql",))}


def mcp_text(value) -> list[dict]:
    """A tool result as the MCP adapters give it: text content blocks."""
    return [{"type": "text", "text": json.dumps(value)}]


def fake_tools(rules: list[dict], calls: list, rows=({"cve_id": "CVE-2021-44228"},)):
    def run_readonly_sql(sql: str) -> list[dict]:
        """Read-only SQL."""
        calls.append(("sql", sql))
        return mcp_text({"ok": True, "data": {"rows": list(rows)}})

    def check_policy(cve_id: str, option: str) -> list[dict]:
        """Governance rules for a CVE and an option."""
        calls.append(("check", cve_id, option))
        return mcp_text({"ok": True, "data": {"facts": {}, "rules": rules}})

    def create_assessment_draft(finding_id: int, decision: str) -> str:
        """Store a draft decision."""
        calls.append(("write", finding_id, decision))
        return json.dumps({"ok": True})

    read = {"readOnlyHint": True}
    return [
        StructuredTool.from_function(run_readonly_sql, metadata=read),
        StructuredTool.from_function(check_policy, metadata=read),
        StructuredTool.from_function(create_assessment_draft, metadata={"readOnlyHint": False}),
    ]


def rule(name, outcome, matched=True):
    """One rule as `check_policy` in `MCP/cve_mcp.py` gives it: "pass" if it did not match."""
    outcome = outcome if matched else "pass"
    return {"rule_id": 1, "name": name, "effect": outcome, "outcome": outcome}


def by_name(tools):
    return {t.name: t for t in tools}


async def test_governance_checks_the_finding_cve_and_the_decision():
    calls = []
    rules = [rule("kev", "BLOCK"), rule("pci", "NEEDS_APPROVAL"), rule("old", "BLOCK", False)]
    verdict = await governance({"result": {"action": DRAFT}}, by_name(fake_tools(rules, calls)))
    assert verdict.violations == ["governance:kev:BLOCK"]
    assert verdict.notes == ["governance:pci:NEEDS_APPROVAL"]
    assert calls[0] == ("sql", "SELECT cve_id FROM app.exposure_finding WHERE finding_id = 7")
    assert calls[1] == ("check", "CVE-2021-44228", "patch")


@pytest.mark.parametrize(
    ("state", "tools", "expected"),
    [
        ({"result": {}}, True, []),
        ({"result": {"action": {"tool": "other", "arguments": {}}}}, True, []),
        ({"result": {"action": DRAFT}}, False, ["governance_check_failed"]),
        (
            {"result": {"action": {**DRAFT, "arguments": {"finding_id": "x"}}}},
            True,
            ["governance_check_failed"],
        ),
    ],
)
async def test_governance_gates_only_drafts_and_fails_closed(state, tools, expected):
    verdict = await governance(state, by_name(fake_tools([], [])) if tools else {})
    assert verdict.violations == expected


async def test_governance_blocks_an_unknown_finding():
    verdict = await governance({"result": {"action": DRAFT}}, by_name(fake_tools([], [], rows=())))
    assert verdict.violations == ["governance_check_failed"]


@pytest.mark.parametrize(("citations", "blocked"), [([], True), (["nvd:CVE-2021-44228:0"], False)])
async def test_needs_evidence_blocks_only_an_answer_without_citations(citations, blocked):
    state = {"result": {"action": DRAFT, "citations": citations}}
    verdict = await governance(state, by_name(fake_tools([rule("pci", "NEEDS_EVIDENCE")], [])))
    name = ["governance:pci:NEEDS_EVIDENCE"]
    assert (verdict.violations, verdict.notes) == ((name, []) if blocked else ([], name))


async def test_no_active_rules_blocks_the_action():
    """No rules means that the governance data is missing or off. That fails closed."""
    verdict = await governance({"result": {"action": DRAFT}}, by_name(fake_tools([], [])))
    assert verdict.violations == ["governance_no_active_rules"]


async def test_approving_a_stored_draft_checks_the_draft_decision():
    calls = []
    rows = ({"cve_id": "CVE-2021-44228", "decision": "accept_risk"},)
    tools = by_name(fake_tools([rule("kev", "BLOCK")], calls, rows=rows))
    approve = {"tool": "record_assessment", "arguments": {"assessment_id": 3, "status": "approved"}}
    verdict = await governance({"result": {"action": approve}}, tools)
    assert verdict.violations == ["governance:kev:BLOCK"]
    assert "a.assessment_id = 3" in calls[0][1]
    assert calls[1] == ("check", "CVE-2021-44228", "accept_risk")

    reject = {"tool": "record_assessment", "arguments": {"assessment_id": 3, "status": "rejected"}}
    assert (await governance({"result": {"action": reject}}, tools)).violations == []


def draft_graph(settings, scripted, tools):
    config = settings(
        features={"critic": False},
        policies=[RULE],
        workflow="test_cve_policy:READER",
        action_tools=["create_assessment_draft"],
        approval_argument="",
    )
    models = scripted(Plan=[PLAN], Result=[READ, result(citations=[CITE], action=DRAFT)])
    return open_graph(config, models, tools)


async def test_the_policy_node_blocks_a_draft_that_a_rule_blocks(settings, scripted):
    calls = []
    async with draft_graph(settings, scripted, fake_tools([rule("kev", "BLOCK")], calls)) as graph:
        outcome = await runtime.run(graph, "t1", runtime.request("Decide."))
    assert outcome["status"] == "blocked"
    assert outcome["state"]["violations"] == ["governance:kev:BLOCK"]
    assert not any(c[0] == "write" for c in calls)


async def test_the_reviewer_sees_the_notes_with_the_draft(settings, scripted):
    calls = []
    tools = fake_tools([rule("pci", "NEEDS_APPROVAL")], calls)
    async with draft_graph(settings, scripted, tools) as graph:
        outcome = await runtime.run(graph, "t1", runtime.request("Decide."))
        assert outcome["status"] == "awaiting_review"
        review = outcome["review"][0]
        assert review["policy_notes"] == ["governance:pci:NEEDS_APPROVAL"]
        done = await runtime.run(
            graph,
            "t1",
            Command(resume={"decision": "approve", "payload_sha256": review["payload_sha256"]}),
        )
    assert done["status"] == "done" and ("write", 7, "patch") in calls


async def test_the_write_gets_the_reviewer_of_the_approval_not_the_model_name(settings, scripted):
    calls = []

    def create_assessment_draft(finding_id: int, decision: str, approved_by: str = "") -> str:
        """Store a draft decision."""
        calls.append(("write", approved_by))
        return json.dumps({"ok": True})

    write = StructuredTool.from_function(create_assessment_draft, metadata={"readOnlyHint": False})
    tools = [*fake_tools([rule("pci", "NEEDS_APPROVAL")], [])[:2], write]
    action = {**DRAFT, "arguments": {**DRAFT["arguments"], "approved_by": "ciso"}}
    config = settings(
        features={"critic": False},
        policies=[RULE],
        workflow="test_cve_policy:READER",
        action_tools=["create_assessment_draft"],
        reviewer_argument="approved_by",
    )
    answer = result(citations=[CITE], action=action)
    models = scripted(Plan=[PLAN, PLAN], Result=[READ, answer, READ, answer])
    async with open_graph(config, models, tools) as graph:
        for thread, reviewer in (("t1", None), ("t2", "alice")):
            outcome = await runtime.run(graph, thread, runtime.request("Decide."))
            sha = outcome["review"][0]["payload_sha256"]
            answer = {"decision": "approve", "payload_sha256": sha}
            done = await runtime.run(
                graph, thread, Command(resume={**answer, "reviewer": reviewer})
            )
            if reviewer is None:
                assert done["status"] == "blocked"
                assert done["state"]["violations"] == ["approval_has_no_reviewer"]
    assert calls == [("write", "alice")]


@pytest.mark.parametrize("outcome", ["DENY", "triggered", None])
async def test_an_unknown_rule_effect_or_no_outcome_blocks(outcome):
    rules = [{"rule_id": 1, "name": "new", "effect": outcome, "outcome": outcome}]
    verdict = await governance({"result": {"action": DRAFT}}, by_name(fake_tools(rules, [])))
    assert verdict.violations == [f"governance:new:{outcome}"]
