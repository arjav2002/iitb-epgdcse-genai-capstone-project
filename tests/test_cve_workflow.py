"""Offline workflow tests. A scripted chat model replaces the real model; the code tools run
in a real MCP server process over stdio."""

import json
from functools import partial
from uuid import uuid4

import httpx
import pytest
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.utils.function_calling import convert_to_openai_tool
from langgraph.checkpoint.memory import InMemorySaver

from capstone.workflow import graph as workflow
from capstone.workflow import utils
from capstone.workflow.context import Context

SOURCE = "import guard\n\ndef check(value):\n    return guard.accept(value)\n"
RECORD = {"cveMetadata": {"cveId": "CVE-2099-12345"}, "containers": {"cna": {"title": "x"}}}


class ScriptedModel(BaseChatModel):
    """Replies by output type. Each reply is (tool name or None for the output tool, args)."""

    script: dict
    seen: list

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools, **kwargs):
        names = [convert_to_openai_tool(tool)["function"]["name"] for tool in tools]
        return self.bind(tool_names=names)

    def _generate(self, messages, stop=None, run_manager=None, tool_names=(), **kwargs):
        output = next(name for name in tool_names if name in self.script)
        self.seen.append((output, messages))
        reply = self.script[output].pop(0)
        if isinstance(reply, Exception):
            raise reply
        name, args = reply
        call = {"name": name or output, "args": args, "id": str(uuid4())}
        return ChatResult(generations=[ChatGeneration(message=AIMessage("", tool_calls=[call]))])


def cited(quote="import guard", start=1, end=1):
    citation = {"path": "app.py", "start_line": start, "end_line": end, "quote": quote}
    return {"text": "claim", "citations": [citation], "evidence_gaps": []}


GAP = {"text": "claim", "citations": [], "evidence_gaps": ["not measured"]}
FIELDS = ("change", "security_benefit", "compatibility_tradeoffs", "availability_tradeoffs")
FIELDS += ("cost_tradeoffs", "residual_risks", "proposed_validation")


def option(option_id, claim=None):
    return {"id": option_id, "name": option_id.title(), **dict.fromkeys(FIELDS, claim or GAP)}


PLAN = {"tasks": ["find the guard"], "evidence_needed": ["the import"]}
PROPOSAL = {"options": [option("upgrade", cited()), option("contain")]}
ANALYSIS = {"analyses": [{"option_id": "upgrade", "findings": [cited()]}], "conclusion": GAP}
NO_FLAW = {"no_substantiated_flaw": True, "objections": [], "evidence_gaps": []}
OBJECTION = {
    "no_substantiated_flaw": False,
    "objections": [{"id": "weak-guard", "option_ids": ["contain"], "claim": cited()}],
    "evidence_gaps": [],
}


def decision(revise=False, dispositions=()):
    return {
        "ranked_option_ids": ["upgrade", "contain"],
        "selected_option_id": "upgrade",
        "rationale": cited(),
        "objection_dispositions": [
            {"objection_id": i, "disposition": "accepted", "reason": GAP} for i in dispositions
        ],
        "residual_risks": [GAP],
        "evidence_gaps": [],
        "request_revision": revise,
        "revision_instructions": ["narrow the change"] if revise else [],
    }


def script(**changes):
    replies = {
        "Plan": [("code_search", {"query": "guard"}), (None, PLAN)],
        "Proposal": [(None, PROPOSAL)],
        "Analysis": [(None, ANALYSIS)] * 3,
        "Critique": [(None, NO_FLAW)],
        "Decision": [(None, decision())],
    }
    replies.update(changes)
    return replies


@pytest.fixture
def case(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(SOURCE, encoding="utf-8", newline="\n")
    cve = tmp_path / "cve.json"
    cve.write_text(json.dumps(RECORD), encoding="utf-8")
    utils.load_repository.cache_clear()
    model = ScriptedModel(script={}, seen=[])
    monkeypatch.setattr(utils, "load_chat_model", lambda context: model)
    app = workflow.builder.compile(checkpointer=InMemorySaver())
    config = {"configurable": {"thread_id": "t"}}

    async def run(replies, start=True, cve_input=str(cve)):
        model.script = replies
        first = {"cve": cve_input, "repo": str(repo)} if start else None
        await app.ainvoke(first, config, context=Context())
        return await app.aget_state(config)

    yield run, model, repo
    utils.load_repository.cache_clear()


def requests_to(model, output):
    return [messages for name, messages in model.seen if name == output]


async def test_runs_to_human_review_with_real_code_tools(case):
    run, model, _ = case
    snapshot = await run(script())
    assert [i.value["decision"]["selected_option_id"] for i in snapshot.interrupts] == ["upgrade"]
    assert snapshot.values["round"] == 0
    tool_result = [m for m in requests_to(model, "Plan")[1] if isinstance(m, ToolMessage)][0]
    assert json.loads(tool_result.content[0]["text"])["data"]["matches"][0]["path"] == "app.py"
    request = json.loads(requests_to(model, "Critique")[0][-1].content)
    assert [c["type"] for c in request["contributions"]] == ["Proposal"] + ["Analysis"] * 3
    decision_request = json.loads(requests_to(model, "Decision")[0][-1].content)
    assert "repository" not in decision_request
    assert decision_request["revision_budget"] == {"current_round": 0, "maximum_revision_rounds": 2}


async def test_rule_failures_go_back_to_the_model(case):
    run, model, _ = case
    wrong = {"options": [option("upgrade", cited("import nothing")), option("contain")]}
    layout = {"options": [option("upgrade", cited("import guard\ndef check(value):", 1, 3))]}
    layout["options"].append(option("contain"))
    unknown = {"analyses": [{"option_id": "ghost", "findings": [GAP]}], "conclusion": GAP}
    replies = script(
        Proposal=[(None, wrong), (None, layout)],
        Analysis=[(None, unknown)] + [(None, ANALYSIS)] * 3,
        Decision=[
            (None, {**decision(), "ranked_option_ids": ["upgrade", "ghost"]}),
            (None, decision()),
        ],
    )
    snapshot = await run(replies)
    assert snapshot.interrupts
    errors = [m.content for m in requests_to(model, "Proposal")[1] if isinstance(m, ToolMessage)]
    assert "quote not found in app.py lines 1-1" in errors[-1]
    quote = snapshot.values["proposal"]["options"][0]["change"]["citations"][0]["quote"]
    assert quote == "import guard\n\ndef check(value):"
    assert any("unknown option ids" in str(m) for m in model.seen)
    assert any("rank each of these option ids once" in str(m) for m in model.seen)


async def test_revision_round_then_review(case):
    run, model, _ = case
    replies = script(
        Proposal=[(None, PROPOSAL)] * 2,
        Analysis=[(None, ANALYSIS)] * 6,
        Critique=[(None, OBJECTION), (None, NO_FLAW)],
        Decision=[(None, decision(True, ["weak-guard"])), (None, decision())],
    )
    snapshot = await run(replies)
    assert snapshot.values["round"] == 1 and snapshot.interrupts
    request = json.loads(requests_to(model, "Proposal")[1][-1].content)
    assert [c["type"] for c in request["revision_context"]][-1] == "Decision"


async def test_resume_after_failure_continues_from_the_failed_step(case):
    run, model, _ = case
    replies = script(Critique=[RuntimeError("provider down"), (None, NO_FLAW)])
    with pytest.raises(RuntimeError, match="provider down"):
        await run(replies)
    proposals = len(requests_to(model, "Proposal"))
    snapshot = await run(replies, start=False)
    assert snapshot.interrupts and len(requests_to(model, "Proposal")) == proposals


async def test_resume_refuses_a_changed_repository(case):
    run, _, repo = case
    with pytest.raises(RuntimeError):
        await run(script(Critique=[RuntimeError("provider down")]))
    (repo / "app.py").write_text("changed\n", encoding="utf-8")
    utils.load_repository.cache_clear()
    with pytest.raises(RuntimeError, match="repository changed"):
        await run(script(), start=False)


async def test_cve_id_is_fetched_from_cve_services(case, monkeypatch):
    run, _, _ = case

    def reply(request):
        assert request.url == "https://cveawg.mitre.org/api/cve/CVE-2099-12345"
        return httpx.Response(200, json=RECORD)

    client = partial(httpx.AsyncClient, transport=httpx.MockTransport(reply))
    monkeypatch.setattr(workflow.httpx, "AsyncClient", client)
    snapshot = await run(script(), cve_input="CVE-2099-12345")
    assert snapshot.values["cve_record"] == RECORD and snapshot.interrupts
