"""Output formats of the model steps. Each class is also the model's output tool."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Id = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,79}$")]
ShortText = Annotated[str, Field(min_length=1, max_length=2000)]
Gaps = Annotated[list[ShortText], Field(max_length=20)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Citation(Strict):
    """An exact quote from the given 1-based line range of one repository file."""

    path: Annotated[str, Field(min_length=1, max_length=400)]
    start_line: Annotated[int, Field(ge=1)]
    end_line: Annotated[int, Field(ge=1)]
    quote: Annotated[str, Field(min_length=1, max_length=4000)]


class Claim(Strict):
    """A short claim. It needs at least one citation or one evidence gap."""

    text: Annotated[str, Field(min_length=1, max_length=12000)]
    citations: Annotated[list[Citation], Field(max_length=12)]
    evidence_gaps: Annotated[list[ShortText], Field(max_length=12)]

    @model_validator(mode="after")
    def evidence_or_gap(self):
        if not self.citations and not self.evidence_gaps:
            raise ValueError("a claim needs a citation or an evidence gap")
        return self


class CitedClaim(Claim):
    citations: Annotated[list[Citation], Field(min_length=1, max_length=12)]


class Plan(Strict):
    """The investigation plan."""

    tasks: Annotated[list[ShortText], Field(min_length=1, max_length=12)]
    evidence_needed: Annotated[list[ShortText], Field(min_length=1, max_length=12)]


class Option(Strict):
    id: Id
    name: Annotated[str, Field(min_length=1, max_length=160)]
    change: Claim
    security_benefit: Claim
    compatibility_tradeoffs: Claim
    availability_tradeoffs: Claim
    cost_tradeoffs: Claim
    residual_risks: Claim
    proposed_validation: Claim


class Proposal(Strict):
    """Distinct remediation options."""

    options: Annotated[list[Option], Field(min_length=2, max_length=8)]

    @model_validator(mode="after")
    def distinct(self):
        if len({o.id for o in self.options}) != len(self.options):
            raise ValueError("duplicate option id")
        if len({o.name.strip().casefold() for o in self.options}) != len(self.options):
            raise ValueError("duplicate option name")
        return self


class OptionAnalysis(Strict):
    option_id: Id
    findings: Annotated[list[Claim], Field(min_length=1, max_length=8)]


class Analysis(Strict):
    """One specialist assessment of every option."""

    analyses: Annotated[list[OptionAnalysis], Field(min_length=1, max_length=8)]
    conclusion: Claim


class Objection(Strict):
    id: Id
    option_ids: Annotated[list[Id], Field(min_length=1, max_length=8)]
    claim: CitedClaim


class Critique(Strict):
    """Supported objections, or no substantiated flaw."""

    no_substantiated_flaw: bool
    objections: Annotated[list[Objection], Field(max_length=15)]
    evidence_gaps: Gaps

    @model_validator(mode="after")
    def verdict_matches(self):
        if self.no_substantiated_flaw == bool(self.objections):
            raise ValueError("give objections, or set no_substantiated_flaw, not both")
        if len({o.id for o in self.objections}) != len(self.objections):
            raise ValueError("duplicate objection id")
        return self


class Disposition(Strict):
    objection_id: Id
    disposition: Literal["accepted", "addressed", "rejected", "unresolved"]
    reason: Claim


class Decision(Strict):
    """The ranking of every option, for human review."""

    ranked_option_ids: Annotated[list[Id], Field(min_length=2, max_length=8)]
    selected_option_id: Id
    rationale: Claim
    objection_dispositions: Annotated[list[Disposition], Field(max_length=15)]
    residual_risks: Annotated[list[Claim], Field(min_length=1, max_length=15)]
    evidence_gaps: Gaps
    request_revision: bool
    revision_instructions: Annotated[list[ShortText], Field(max_length=8)]

    @model_validator(mode="after")
    def consistent(self):
        if self.selected_option_id != self.ranked_option_ids[0]:
            raise ValueError("select the first ranked option")
        if len(set(self.ranked_option_ids)) != len(self.ranked_option_ids):
            raise ValueError("rank each option once")
        if self.request_revision != bool(self.revision_instructions):
            raise ValueError("a revision request needs instructions, and only then")
        return self
