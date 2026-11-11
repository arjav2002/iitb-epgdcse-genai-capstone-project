"""The CVE remediation workflow: one CVE record, one repository folder, ranked options."""

import json
import re
from collections.abc import Callable
from pathlib import Path

import httpx
from langchain.agents import create_agent
from langchain.agents.middleware import ModelCallLimitMiddleware, ToolCallLimitMiddleware
from langchain.agents.structured_output import ToolStrategy
from langchain_mcp_adapters.tools import load_mcp_tools
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import RetryPolicy, interrupt
from pydantic import BaseModel, create_model, model_validator

from capstone.modules.tools.controllers.source_evidence import (
    CVE_ID_PATTERN,
    MAX_CVE_RECORD_BYTES,
    EvidenceStore,
    bounded_bytes,
    parse_cve_record,
)
from capstone.workflow import prompts, utils
from capstone.workflow.context import Context
from capstone.workflow.schemas import Analysis, Citation, Critique, Decision, Plan, Proposal
from capstone.workflow.state import InputState, State

CVE_API = "https://cveawg.mitre.org/api/cve/{}"
ANALYSES = ("security", "compatibility", "operations")
# The next model sees only the output type, never the node or its specialty.
OUTPUT_TYPE = {
    "plan": "Plan",
    "proposal": "Proposal",
    **dict.fromkeys(ANALYSES, "Analysis"),
    "critique": "Critique",
    "decision": "Decision",
}
Rule = Callable[[BaseModel, State], None]


def repository(state: State, context: Context) -> EvidenceStore:
    return utils.load_repository(state["repo"], tuple(utils.exclude_dirs(context)))


async def load_inputs(state: State, runtime: Runtime[Context]) -> dict:
    """Get the raw CVE record and scan the repository."""
    if re.fullmatch(CVE_ID_PATTERN, state["cve"]):
        async with httpx.AsyncClient(timeout=30) as http:
            reply = await http.get(CVE_API.format(state["cve"]))
        reply.raise_for_status()
        if len(reply.content) > MAX_CVE_RECORD_BYTES:
            raise ValueError("cve_record_too_large")
        data = reply.content
    else:
        data = bounded_bytes(Path(state["cve"]).absolute(), MAX_CVE_RECORD_BYTES)
    store = repository(state, runtime.context)
    summary = store.summary()
    return {
        "cve_record": parse_cve_record(data),
        "manifest_sha256": store.manifest_sha256,
        "repository": {key: summary[key] for key in ("text_file_count", "top_level_entries")},
        "round": 0,
        "revision_context": [],
    }


# --- Rules that need the source or the earlier outputs ---


def check_citations(value: object, store: EvidenceStore) -> None:
    """Each quote must be in its lines. A quote that differs only in layout is replaced."""
    if isinstance(value, Citation):
        value.quote = store.cited_text(value.path, value.start_line, value.end_line, value.quote)
    elif isinstance(value, BaseModel):
        for item in value.__dict__.values():
            check_citations(item, store)
    elif isinstance(value, list):
        for item in value:
            check_citations(item, store)


def option_ids(state: State) -> set[str]:
    return {option["id"] for option in state["proposal"]["options"]}


def known_option_ids(output: Analysis | Critique, state: State) -> None:
    named = {a.option_id for a in getattr(output, "analyses", [])}
    named |= {i for o in getattr(output, "objections", []) for i in o.option_ids}
    if not named <= option_ids(state):
        raise ValueError(f"unknown option ids: {sorted(named - option_ids(state))}")


def complete_ranking(output: Decision, state: State) -> None:
    if sorted(output.ranked_option_ids) != sorted(option_ids(state)):
        raise ValueError(f"rank each of these option ids once: {sorted(option_ids(state))}")


def all_objections_disposed(output: Decision, state: State) -> None:
    expected = sorted(o["id"] for o in state["critique"]["objections"])
    if sorted(d.objection_id for d in output.objection_dispositions) != expected:
        raise ValueError(f"dispose of each of these objection ids once: {expected}")


def revision_is_grounded(output: Decision, state: State) -> None:
    critique = state["critique"]
    if output.request_revision and not (critique["objections"] or critique["evidence_gaps"]):
        raise ValueError("a revision needs a critic objection or evidence gap")


def checked(output_type: type[BaseModel], state: State, store: EvidenceStore, rules: list[Rule]):
    """The output type with the source and state rules added. A failed rule goes back to the
    model as a validation error, and the model can correct its output."""

    def check(self):
        check_citations(self, store)
        for rule in rules:
            rule(self, state)
        return self

    return create_model(
        output_type.__name__,
        __base__=output_type,
        __doc__=output_type.__doc__,
        __validators__={"check": model_validator(mode="after")(check)},
    )


# --- Nodes ---


def model_step(
    field: str,
    output_type: type[BaseModel],
    prompt: str,
    task: str,
    *,
    reads: tuple[str, ...] = (),
    tools: bool = True,
    rules: tuple[Rule, ...] = (),
):
    """A node in which one agent writes one `output_type` result to `field`."""

    async def node(state: State, runtime: Runtime[Context]) -> dict:
        context = runtime.context
        store = repository(state, context)
        if store.manifest_sha256 != state["manifest_sha256"]:
            raise RuntimeError("the repository changed after the run started")
        request = {
            "cve_record": state["cve_record"],
            "contributions": [{"type": OUTPUT_TYPE[r], "output": state[r]} for r in reads],
        }
        if tools:
            request["repository"] = state["repository"]
        if field == "proposal" and state["revision_context"]:
            request["revision_context"] = state["revision_context"]
        if field == "decision":
            request["revision_budget"] = {
                "current_round": state["round"],
                "maximum_revision_rounds": context.max_revision_rounds,
            }

        async def run(code_tools: list) -> dict:
            middleware = [
                ModelCallLimitMiddleware(
                    run_limit=context.model_calls_per_step, exit_behavior="end"
                )
            ]
            if code_tools:
                # One limit for each code tool, so that the output tool is never counted.
                middleware += [
                    ToolCallLimitMiddleware(
                        tool_name=t.name, run_limit=context.calls_per_tool_per_step
                    )
                    for t in code_tools
                ]
            agent = create_agent(
                utils.load_chat_model(context),
                code_tools,
                system_prompt=f"{prompts.SYSTEM_PROMPT}\n\n{prompt}\n\nTask: {task}",
                response_format=ToolStrategy(checked(output_type, state, store, list(rules))),
                middleware=middleware,
            )
            message = json.dumps(request, ensure_ascii=False)
            return await agent.ainvoke({"messages": [{"role": "user", "content": message}]})

        if tools:
            client = utils.code_tools_client(state["repo"], context, state["manifest_sha256"])
            failure: Exception | None = None
            async with client.session("code") as session:
                try:
                    result = await run(await load_mcp_tools(session))
                except Exception as error:
                    # Raise after the session closes, so the error is not in an ExceptionGroup.
                    failure = error
            if failure is not None:
                raise failure
        else:
            result = await run([])
        if result.get("structured_response") is None:
            raise RuntimeError(f"{field}: the step limit ended the step without a valid output")
        return {field: result["structured_response"].model_dump()}

    return node


def revise_options(state: State) -> dict:
    """Start a new round. Keep the plan; give the old round to the option generator."""
    return {
        "round": state["round"] + 1,
        "revision_context": [
            {"type": OUTPUT_TYPE[field], "output": state[field]}
            for field in ("proposal", *ANALYSES, "critique", "decision")
        ],
    }


def human_review(state: State) -> dict:
    """Stop for a person. The workflow never approves its own recommendation."""
    return {
        "human_decision": interrupt(
            {
                "options": state["proposal"]["options"],
                "decision": state["decision"],
                "revision_rounds": state["round"],
                "security_proven": False,
            }
        )
    }


def after_ranking(state: State, runtime: Runtime[Context]) -> str:
    if (
        state["decision"]["request_revision"]
        and state["round"] < runtime.context.max_revision_rounds
    ):
        return "revise-options"
    return "human-review"


# --- The graph ---

builder = StateGraph(State, input_schema=InputState, context_schema=Context)
builder.add_node("load-inputs", load_inputs, retry_policy=RetryPolicy(max_attempts=3))
builder.add_node(
    "plan-work",
    model_step(
        "plan",
        Plan,
        prompts.PLAN_PROMPT,
        "Plan a source-grounded assessment. Identify the evidence each analysis needs.",
    ),
)
builder.add_node(
    "generate-options",
    model_step(
        "proposal",
        Proposal,
        prompts.PROPOSAL_PROMPT,
        "Find the relevant source with the tools, then generate distinct remediation options. "
        "Keep claims short and quotes minimal. Mark unmeasured cost, availability, and "
        "proposed tests as evidence gaps.",
        reads=("plan",),
    ),
)
for _field, _focus in {
    "security": "security correctness and the most important unresolved risk",
    "compatibility": "compatibility with callers, declared dependency versions, and stored data",
    "operations": "deployment and rollback; no measured result is supplied, so mark gaps",
}.items():
    builder.add_node(
        f"assess-{_field}",
        model_step(
            _field,
            Analysis,
            prompts.ANALYSIS_PROMPT,
            f"Assess {_focus}. Give one short finding per option. "
            "In the conclusion name the preferred option and the material risks.",
            reads=("proposal",),
            rules=(known_option_ids,),
        ),
    )
builder.add_node(
    "challenge-evidence",
    model_step(
        "critique",
        Critique,
        prompts.CRITIQUE_PROMPT,
        "Check the anonymous contributions. Give only material supported objections, "
        "otherwise no_substantiated_flaw. Do not request tests as though they ran.",
        reads=("proposal", *ANALYSES),
        rules=(known_option_ids,),
    ),
)
builder.add_node(
    "rank-options",
    model_step(
        "decision",
        Decision,
        prompts.RANK_PROMPT,
        "Rank the reviewed options.",
        reads=("proposal", *ANALYSES, "critique"),
        tools=False,
        rules=(complete_ranking, all_objections_disposed, revision_is_grounded),
    ),
)
builder.add_node("revise-options", revise_options)
builder.add_node("human-review", human_review)

builder.add_edge(START, "load-inputs")
builder.add_edge("load-inputs", "plan-work")
builder.add_edge("plan-work", "generate-options")
for _field in ANALYSES:
    builder.add_edge("generate-options", f"assess-{_field}")
builder.add_edge([f"assess-{_field}" for _field in ANALYSES], "challenge-evidence")
builder.add_edge("challenge-evidence", "rank-options")
builder.add_conditional_edges("rank-options", after_ranking, ["revise-options", "human-review"])
builder.add_edge("revise-options", "generate-options")
builder.add_edge("human-review", END)

graph = builder.compile(name="CVE remediation")
