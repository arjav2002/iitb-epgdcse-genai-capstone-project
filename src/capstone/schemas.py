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


class InputState(TypedDict):
    request: str
    tenant: NotRequired[str]
    """The organization that the request is for. Used only when `memory.tenants` is on."""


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
    proposed_lesson: str
    """The key of the pending lesson that the reflect step proposed for this run, if any."""
