"""Typed state and the typed outputs of the model steps."""

from typing import Annotated, Any, Literal, TypedDict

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


class Report(Strict):
    """A specialist's answer to one hand-off."""

    findings: Annotated[list[Text], Field(min_length=1, max_length=12)]
    citations: Annotated[list[str], Field(max_length=20)]
    """IDs of the passages or records that support the findings."""
    gaps: Annotated[list[Text], Field(max_length=12)]


class Action(Strict):
    """A change to the outside world. It runs only after a person approves it exactly."""

    tool: str
    arguments: dict[str, JsonValue]


class Result(Strict):
    answer: Text
    citations: Annotated[list[str], Field(max_length=20)]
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


class InputState(TypedDict):
    request: str


class State(InputState, total=False):
    status: Literal["running", "blocked", "awaiting_review", "rejected", "done"]
    guardrail_findings: list[str]
    violations: list[str]
    lessons: list[str]
    plan: dict
    replans: int
    result: dict
    critique: dict
    rounds: int
    payload_sha256: str
    review: dict
    action_result: Any
