from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Option(StrictModel):
    id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    facts: dict[str, JsonValue] = Field(default_factory=dict)


class DecisionRequest(StrictModel):
    question: str = Field(min_length=1, max_length=8000)
    options: list[Option] = Field(min_length=2, max_length=8)
    specialists: list[str] | None = None
    tags: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def unique_options(self):
        if len({option.id for option in self.options}) != len(self.options):
            raise ValueError("Option IDs must be unique.")
        return self


class Passage(StrictModel):
    id: str
    tenant_id: str
    source: str
    date: str
    version: str
    text: str
    embedding: list[float] = Field(default_factory=list)
    embedding_model: str = ""


class Citation(StrictModel):
    passage_id: str
    quote: str = Field(min_length=1)


class Claim(StrictModel):
    text: str = Field(min_length=1, max_length=4000)
    citations: list[Citation] = Field(default_factory=list)
    evidence_gap: bool = False

    @model_validator(mode="after")
    def cite_or_abstain(self):
        if not self.citations and not self.evidence_gap:
            raise ValueError("A claim needs a citation or an explicit evidence gap.")
        return self


class AgentResult(StrictModel):
    claims: list[Claim] = Field(default_factory=list)
    objections: list[Claim] = Field(default_factory=list)
    ranking: list[str] = Field(default_factory=list)
    request_revision: bool = False
    no_substantiated_flaw: bool = False


class ToolCall(StrictModel):
    name: str
    arguments: dict[str, JsonValue] = Field(default_factory=dict)


class AgentTurn(StrictModel):
    tool_call: ToolCall | None = None
    final: AgentResult | None = None

    @model_validator(mode="after")
    def exactly_one(self):
        if (self.tool_call is None) == (self.final is None):
            raise ValueError("Return exactly one tool call or one final result.")
        return self


class RuleResult(StrictModel):
    rule_id: str
    option_id: str
    status: Literal["PASS", "BLOCK", "MISSING"]
    message: str


class DecisionPayload(StrictModel):
    case_id: str
    tenant_id: str
    question: str
    options: list[Option]
    ranking: list[str]
    rationale: list[Claim]
    objections: list[Claim]
    residual_risks: list[str]
    rule_results: list[RuleResult] = Field(default_factory=list)
    status: Literal["READY", "BLOCKED", "NEEDS_EVIDENCE"] = "NEEDS_EVIDENCE"
    round_count: int = 0


class CaseRecord(StrictModel):
    id: str
    tenant_id: str
    request: DecisionRequest
    status: str = "created"
    payload: DecisionPayload | None = None
    payload_hash: str | None = None
    record_id: str | None = None
    feedback: str | None = None


class Event(StrictModel):
    id: int
    node: str
    kind: str
    message: str
    data: dict[str, JsonValue] = Field(default_factory=dict)
    timestamp: datetime


class ToolFailure(StrictModel):
    code: str
    message: str
    retryable: bool = False


class ToolResult(StrictModel):
    data: JsonValue = None
    error: ToolFailure | None = None


class ReviewRequest(StrictModel):
    action: Literal["approve", "edit", "reject"]
    payload_hash: str
    reason: str = Field(min_length=1, max_length=1000)
    edited_payload: DecisionPayload | None = None

    @model_validator(mode="after")
    def edit_payload(self):
        if (self.action == "edit") != (self.edited_payload is not None):
            raise ValueError("Only an edit must include an edited payload.")
        return self
