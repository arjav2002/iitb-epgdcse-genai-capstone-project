"""Typed state and the typed outputs of the model calls."""

import json
import re
from typing import Annotated, Any, Literal, NotRequired, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, JsonValue

Text = Annotated[str, Field(min_length=1, max_length=12000)]
Answer = Annotated[str, Field(min_length=1, max_length=30000)]

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Plan(Strict):
    """The plan that the user sees. Each step names the agent that does it."""

    steps: Annotated[list[Text], Field(min_length=1, max_length=12)]


class Handoff(Strict):
    """The typed message from the supervisor to one specialist."""

    task: Text


class Citation(Strict):
    """A passage ID that a tool returned in this run, and an exact quote from that passage."""

    passage_id: Annotated[
        str,
        Field(
            min_length=1,
            max_length=200,
            description="A passage ID exactly as listed, such as the tool name. Do not add "
            "arguments to it.",
        ),
    ]
    verbatim_quote: Annotated[
        str,
        Field(
            min_length=1,
            max_length=1000,
            description="An exact substring of the passage, such as one field `key: value`. "
            "Do not join fields or paraphrase. For another part of the same passage, use "
            "another citation with the same passage ID.",
        ),
    ]


def _unquote(text: str) -> str:
    try:
        return json.loads(f'"{text}"')
    except ValueError:
        return text.replace('\\"', '"')


# A citation list whose quotes have raw or escaped quote marks inside, as models send when they
# quote JSON. A quote ends only at the `"}` before the next citation or the end of the list.
_CITATION = re.compile(
    r'\{\s*"passage_id"\s*:\s*"(?P<id>[^"]*)"\s*,\s*"verbatim_quote"\s*:\s*"(?P<quote>.*?)"\s*\}'
    r'(?=\s*(?:,\s*\{\s*"passage_id"|\]\s*$))',
    re.DOTALL,
)


def opened(value: Any) -> Any:
    """Some models send a list as its JSON text. Open it, so the list is checked as usual. When
    the text is not valid JSON, read the citations from it; the citation check later still
    matches each quote against its passage."""
    if isinstance(value, str) and value.strip()[:1] == "[":
        try:
            return json.loads(value, strict=False)
        except ValueError:
            pass
        found = [
            {"passage_id": m["id"], "verbatim_quote": _unquote(m["quote"])}
            for m in _CITATION.finditer(value.strip())
        ]
        if found:
            return found
    return value


Citations = Annotated[list[Citation], Field(max_length=60), BeforeValidator(opened)]


class Report(Strict):
    """A specialist's answer to one hand-off."""

    findings: Annotated[list[Text], Field(min_length=1, max_length=12)]
    citations: Citations
    """The passages that support the findings, each with an exact quote."""
    gaps: Annotated[list[Text], Field(max_length=12)]


class Action(Strict):
    """A change to the outside world. It runs only after a person approves it exactly."""

    tool: Annotated[
        str,
        Field(description="A tool name from the action catalogue. Never prose."),
    ]
    arguments: Annotated[
        dict[str, JsonValue],
        Field(
            description="The tool's exact arguments. JSON fields are JSON values, not prose."
        ),
    ]

class AssetAction(Strict):
    """One affected asset and what to do about it. Per-asset detail lives here, not in `answer`."""

    ci: str
    version: str | None = None
    action: str | None = None   # e.g. "upgrade php-fpm to 8.2.35"
    due: str | None = None

class Result(Strict):
    """The final answer to the request, with its citations."""

    answer: Annotated[
        Answer,
        Field(
            description="The answer to the request, in sentences, with each fact that it asks "
            "for and its value. Not a title. Per-asset rows also go in `assets`. End with an "
            "implementation plan: dev, staging, prod; each stage with window or start time, "
            "timeout, replica limit, health check, and rollback; prod also with CR type, "
            "approvers, CAB rule, and freeze; then verification and re-scan."
        ),
    ]
    assets: Annotated[list[AssetAction], Field(max_length=100)] = []
    """Each affected asset and its remediation; keeps `answer` short on multi-asset runs."""
    citations: Annotated[
        Citations,
        Field(
            description="Passages that a tool returned in this run. A memory fact ID is not a "
            "passage ID, so do not cite it. A memory fact can still be used to generate the answer."
        ),
    ]
    contradiction: str = ""
    action: Annotated[
        Action | None,
        Field(
            description="The remediation decision for every CVE assessment. Required "
            "when the CVE has an affected finding; null only when no finding exists. "
            "One action covers one finding; list other findings in `assets` and `answer`."
        ),
    ] = None


class Critique(Strict):
    objections: Annotated[list[Text], Field(max_length=10)]
    """Material objections with their evidence. Empty when there is no substantiated flaw."""


Short = Annotated[str, Field(min_length=1, max_length=300)]


class Triple(Strict):
    """Semantic memory: one fact as subject, predicate, and object, and when it holds."""

    subject: Short
    predicate: Short
    object: Short
    context: Annotated[str, Field(max_length=1000)] | None = None


class Episode(Strict):
    """Episodic memory: one run, kept as an example for later runs."""

    observation: Text
    """The request and the situation."""
    thoughts: Text
    """The reasoning of the agents: what they decided, and why."""
    action: Text
    """What they did: tools, hand-offs, and the proposed action."""
    result: Text
    """How it went, with the feedback: critic, policy, guardrails, and the reviewer."""


class InputState(TypedDict):
    request: NotRequired[str]
    """A new request on the thread. Each request starts a new run."""
    close: NotRequired[bool]
    """True closes the session: reflect on it, and propose general memory for review."""
    case_tools: NotRequired[list[dict]]
    """C0 only: the read tool calls (`{"tool": ..., "args": {...}}`) whose outputs are the case
    data of this request (`capstone.workflows.fixed_path`). C1 and C2 find the case data with
    their own tools, so they ignore it."""


def merge(old: dict | None, new: dict | None) -> dict:
    return {**(old or {}), **(new or {})}


class State(InputState, total=False):
    messages: Annotated[list[AnyMessage], add_messages]
    """The thread's history, kept by the checkpointer across runs: each request, the work
    node's tool calls and replies, and each reviewed action as a tool call and its reply."""
    status: Literal["running", "blocked", "awaiting_review", "rejected", "done"]
    guardrail_findings: list[str]
    scope_reason: str
    """The scope model's reason for its verdict on the request. Empty when no scope check ran."""
    violations: list[str]
    policy_notes: list[str]
    """Policy findings that do not block. The reviewer sees them with the action."""
    plan: dict
    replans: int
    result: dict
    evidence: Annotated[dict[str, str], merge]
    """Passage ID -> text, for every passage that a tool returned in this thread."""
    critique: dict
    rounds: int
    payload_sha256: str
    review: dict
    action_result: Any
    baseline: dict[str, dict]
    """Session memory key -> {"content", "general": key} as it was at the start of the
    session (the copied general facts) or at the last close. The `reflect` node compares the session
    memory with it, because a LangMem update keeps only `content` in the stored value."""
    episodes_closed: list[str]
    """The keys of the session's episodes that a close already proposed."""
    messages_closed: int
    """How many `messages` a close already gave to the prompt optimizer."""
    run_start: int
    """The length of `messages` before this run's request, so the run's own messages are known."""
    memory_requests: list[dict]
    """The general-memory approval requests (LangChain `ActionRequest`s) that wait for review."""
    proposed_prompts: Annotated[dict[str, str], merge]
    """Agent -> a prompt change that the optimizer proposed. Prompts are code: a person reviews
    the change as a code change (`capstone prompts diff`)."""
    summarized_messages: list[AnyMessage]
    """With `memory.summarize`: the history that the agents see, with a LangMem summary of the
    older messages in place of them."""
    context: dict
    """LangMem's running summary of the thread (`SummarizationNode`)."""
