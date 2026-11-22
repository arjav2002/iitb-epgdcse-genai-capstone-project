"""Typed state and the typed outputs of the model steps."""

from typing import Annotated, Any, Literal, NotRequired, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages
from pydantic import BaseModel, ConfigDict, Field, JsonValue

Text = Annotated[str, Field(min_length=1, max_length=4000)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Plan(Strict):
    """The plan that the user sees. Each step names the agent that does it."""

    steps: Annotated[list[Text], Field(min_length=1, max_length=12)]
    assumptions: Annotated[list[Text], Field(max_length=12)]


class Handoff(Strict):
    """The typed message from the supervisor to one specialist."""

    task: Text
    context: Annotated[str, Field(max_length=8000)] = ""


class Citation(Strict):
    """A passage ID that a tool returned in this run, and an exact quote from that passage."""

    passage_id: Annotated[str, Field(min_length=1, max_length=200)]
    quote: Annotated[str, Field(min_length=1, max_length=1000)]


Citations = Annotated[list[Citation], Field(max_length=20)]


class Report(Strict):
    """A specialist's answer to one hand-off."""

    findings: Annotated[list[Text], Field(min_length=1, max_length=12)]
    citations: Citations
    """The passages that support the findings, each with an exact quote."""
    gaps: Annotated[list[Text], Field(max_length=12)]


class Action(Strict):
    """A change to the outside world. It runs only after a person approves it exactly."""

    tool: str
    arguments: dict[str, JsonValue]


class Result(Strict):
    answer: Text
    citations: Citations
    plan_contradicted: bool = False
    """True when a tool result shows that the plan is wrong. The plan step then runs again."""
    contradiction: str = ""
    action: Action | None = None


class Critique(Strict):
    objections: Annotated[list[Text], Field(max_length=10)]
    """Material objections with their evidence. Empty when there is no substantiated flaw."""


class Lesson(Strict):
    text: Text
    applies_when: Annotated[list[Annotated[str, Field(max_length=80)]], Field(max_length=10)]
    """Words that a request must contain for this lesson to apply."""


class Reflection(Strict):
    lesson: Lesson | None = None
    """None when the case teaches nothing new."""


class Correction(Strict):
    """A change to one general lesson, from what the agents did to its copy in a session."""

    general_id: Annotated[str, Field(min_length=1, max_length=100)]
    lesson: Lesson | None = None
    """The corrected lesson. None: the general lesson is wrong, so retire it."""


class SessionReflection(Strict):
    """What a closed session teaches every later session. A person approves each item."""

    lessons: Annotated[list[Lesson], Field(max_length=5)]
    """New general lessons. Each one must hold for all users, with no user or tenant details."""
    corrections: Annotated[list[Correction], Field(max_length=5)]


class InputState(TypedDict):
    request: NotRequired[str]
    """A new request on the thread. Each request starts a new run."""
    close: NotRequired[bool]
    """True closes the session: reflect on it, and propose general lessons for review."""
    tenant: NotRequired[str]
    """The organization that the request is for. Used only when `memory.tenants` is on."""
    user_id: NotRequired[str]
    """The user of the session, for the record. The session memory namespace takes the user
    from `config["configurable"]["user_id"]`, as LangMem does; `Engine` sets both."""


def merge(old: dict | None, new: dict | None) -> dict:
    return {**(old or {}), **(new or {})}


class State(InputState, total=False):
    messages: Annotated[list[AnyMessage], add_messages]
    """The thread's history, kept by the checkpointer across runs: each request, the work
    step's tool calls and replies, and each reviewed action as a tool call and its reply."""
    status: Literal["running", "blocked", "awaiting_review", "rejected", "done"]
    guardrail_findings: list[str]
    violations: list[str]
    lessons: list[str]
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
    """Session memory key -> {"content", "general_id"} as it was at the start of the session
    (the copied general lessons) or at the last close. The reflect step compares the session
    memory with it, because a LangMem update keeps only `content` in the stored value."""
    session_tenant: str | None
    """The tenant of the session's first request. A request for another tenant is blocked."""
    outcomes: list[dict]
    """One short record for each finished run of the session, for the reflect step."""
    proposed_lessons: list[str]
    """The keys of the pending general lessons that the last close proposed."""
