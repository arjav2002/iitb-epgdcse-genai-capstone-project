"""Bounded input, model output, and configuration contracts for fix-withheld trials."""

from copy import deepcopy
from datetime import date
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Text = Annotated[str, Field(min_length=1, max_length=12000)]
ShortText = Annotated[str, Field(min_length=1, max_length=2000)]
Identifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,79}$")]
ModelIdentifier = Annotated[str, Field(pattern=r"^[a-z0-9-]+/[A-Za-z0-9._:-]+$", max_length=150)]
ToolName = Literal["code.list_files", "code.read_file", "code.search"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False, allow_inf_nan=False)


class VulnerabilityMetadata(StrictModel):
    id: Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,19}$")]
    publication_date: date | None = None
    description: Text | None = None
    cwes: (
        Annotated[
            list[Annotated[str, Field(pattern=r"^CWE-[1-9][0-9]{0,5}$")]],
            Field(max_length=30),
        ]
        | None
    ) = None
    severity: Annotated[str, Field(min_length=1, max_length=120)] | None = None
    affected_versions: Annotated[list[ShortText], Field(max_length=30)] | None = None


class TrialCase(StrictModel):
    case_id: Annotated[str, Field(min_length=1, max_length=120)]
    question: Text
    architecture: Annotated[list[ShortText], Field(max_length=30)]
    constraints: Annotated[list[ShortText], Field(max_length=30)]
    weakness_summary: Text
    vulnerability: VulnerabilityMetadata | None = None


class ManifestEntry(StrictModel):
    path: Annotated[str, Field(min_length=1, max_length=240)]
    size_bytes: Annotated[int, Field(strict=True, ge=0, le=262144)]
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class Manifest(StrictModel):
    files: Annotated[list[ManifestEntry], Field(min_length=1, max_length=100)]

    @model_validator(mode="after")
    def bounded_unique_files(self):
        names = [entry.path.casefold() for entry in self.files]
        if len(set(names)) != len(names):
            raise ValueError("duplicate_manifest_path")
        if sum(entry.size_bytes for entry in self.files) > 2097152:
            raise ValueError("corpus_too_large")
        return self


class Citation(StrictModel):
    path: Annotated[str, Field(min_length=1, max_length=240)]
    start_line: Annotated[int, Field(strict=True, ge=1)]
    end_line: Annotated[int, Field(strict=True, ge=1)]
    quote: Annotated[str, Field(min_length=1, max_length=4000)]


class Claim(StrictModel):
    text: Text
    citations: Annotated[list[Citation], Field(max_length=12)] = Field(default_factory=list)
    evidence_gaps: Annotated[list[ShortText], Field(max_length=12)] = Field(default_factory=list)

    @model_validator(mode="after")
    def require_evidence_or_gap(self):
        if not self.citations and not self.evidence_gaps:
            raise ValueError("claim_requires_citation_or_explicit_evidence_gap")
        if any(not gap.strip() for gap in self.evidence_gaps):
            raise ValueError("empty_evidence_gap")
        return self


class Plan(StrictModel):
    tasks: Annotated[list[ShortText], Field(min_length=1, max_length=12)]
    evidence_needed: Annotated[list[ShortText], Field(min_length=1, max_length=12)]


class RemediationOption(StrictModel):
    id: Identifier
    name: Annotated[str, Field(min_length=1, max_length=160)]
    change: Claim
    security_benefit: Claim
    compatibility_tradeoffs: Claim
    availability_tradeoffs: Claim
    cost_tradeoffs: Claim
    residual_risks: Claim
    proposed_validation: Claim


class Proposal(StrictModel):
    options: Annotated[list[RemediationOption], Field(min_length=3, max_length=5)]

    @model_validator(mode="after")
    def distinct_options(self):
        if len({option.id for option in self.options}) != len(self.options):
            raise ValueError("duplicate_option_id")
        if len({option.name.strip().casefold() for option in self.options}) != len(self.options):
            raise ValueError("duplicate_option_name")
        return self


class OptionAnalysis(StrictModel):
    option_id: Identifier
    findings: Annotated[list[Claim], Field(min_length=1, max_length=8)]


class SpecialistAnalysis(StrictModel):
    analyses: Annotated[list[OptionAnalysis], Field(min_length=1, max_length=5)]
    conclusion: Claim


class Objection(StrictModel):
    id: Identifier
    option_ids: Annotated[list[Identifier], Field(min_length=1, max_length=5)]
    claim: Claim


class Critique(StrictModel):
    no_substantiated_flaw: bool
    objections: Annotated[list[Objection], Field(max_length=15)]
    evidence_gaps: Annotated[list[ShortText], Field(max_length=20)]

    @model_validator(mode="after")
    def honest_critique(self):
        if self.no_substantiated_flaw == bool(self.objections):
            raise ValueError("state_no_substantiated_flaw_or_supply_supported_objections")
        if any(not objection.claim.citations for objection in self.objections):
            raise ValueError("objection_requires_source_citation")
        if len({objection.id for objection in self.objections}) != len(self.objections):
            raise ValueError("duplicate_objection_id")
        return self


class ObjectionDisposition(StrictModel):
    objection_id: Identifier
    disposition: Literal["accepted", "addressed", "rejected", "unresolved"]
    reason: Claim


class Decision(StrictModel):
    ranked_option_ids: Annotated[list[Identifier], Field(min_length=3, max_length=5)]
    selected_option_id: Identifier
    rationale: Claim
    objection_dispositions: Annotated[list[ObjectionDisposition], Field(max_length=15)]
    residual_risks: Annotated[list[Claim], Field(min_length=1, max_length=15)]
    evidence_gaps: Annotated[list[ShortText], Field(max_length=20)]


OUTPUT_MODELS = {
    "plan": Plan,
    "proposal": Proposal,
    "analysis": SpecialistAnalysis,
    "critique": Critique,
    "decision": Decision,
}
Contract = Literal["plan", "proposal", "analysis", "critique", "decision"]


class ListArguments(StrictModel):
    pass


class ReadArguments(StrictModel):
    path: Annotated[str, Field(min_length=1, max_length=240)]
    start_line: Annotated[int, Field(strict=True, ge=1)] = 1
    end_line: Annotated[int, Field(strict=True, ge=1)] = 80

    @model_validator(mode="after")
    def bounded_lines(self):
        if not 0 <= self.end_line - self.start_line < 100:
            raise ValueError("line_range_must_contain_1_to_100_lines")
        return self


class SearchArguments(StrictModel):
    query: Annotated[str, Field(min_length=1, max_length=200)]
    limit: Annotated[int, Field(strict=True, ge=1, le=50)] = 30
    path: Annotated[str, Field(min_length=1, max_length=240)] | None = None

    @model_validator(mode="after")
    def nonempty_literal(self):
        if not self.query.strip() or "\n" in self.query or "\r" in self.query:
            raise ValueError("query_must_be_one_nonempty_literal_line")
        return self


class ListCall(StrictModel):
    tool: Literal["code.list_files"]
    arguments: ListArguments


class ReadCall(StrictModel):
    tool: Literal["code.read_file"]
    arguments: ReadArguments


class SearchCall(StrictModel):
    tool: Literal["code.search"]
    arguments: SearchArguments


class ToolRequest(StrictModel):
    kind: Literal["tool_call"]
    call: Annotated[ListCall | ReadCall | SearchCall, Field(discriminator="tool")]


class FinalResponse[Output: StrictModel](StrictModel):
    kind: Literal["final"]
    output: Output


class ResponseEnvelope[Response](StrictModel):
    response: Response


def strict_response_schema(model: type[BaseModel]) -> dict[str, Any]:
    schema = model.model_json_schema()
    definitions = schema.get("$defs", {})
    if "Claim" in definitions:
        cited = deepcopy(definitions["Claim"])
        cited["properties"]["citations"]["minItems"] = 1
        gap = deepcopy(definitions["Claim"])
        gap["properties"]["evidence_gaps"]["minItems"] = 1
        definitions["Claim"] = {"anyOf": [cited, gap]}
        if "Objection" in definitions:
            definitions["Objection"]["properties"]["claim"] = deepcopy(cited)

    def normalize(value: Any) -> None:
        if isinstance(value, dict):
            value.pop("default", None)
            value.pop("discriminator", None)
            if "oneOf" in value:
                value["anyOf"] = value.pop("oneOf")
            if value.get("type") == "object":
                value["required"] = list(value.get("properties", {}))
                value["additionalProperties"] = False
            for child in value.values():
                normalize(child)
        elif isinstance(value, list):
            for child in value:
                normalize(child)

    normalize(schema)
    return schema


class ModelNode(StrictModel):
    id: Identifier
    kind: Literal["model"] = "model"
    contract: Contract
    model: ModelIdentifier
    prompt: Annotated[str, Field(min_length=1, max_length=240)]
    task: ShortText
    max_output_tokens: Annotated[int, Field(strict=True, ge=100, le=12000)] = 3500
    min_output_tokens: Annotated[int, Field(strict=True, ge=100, le=12000)] = 100
    input_usd_per_million: Annotated[float, Field(gt=0)]
    output_usd_per_million: Annotated[float, Field(gt=0)]
    allowed_tools: list[ToolName] = Field(
        default_factory=lambda: ["code.list_files", "code.read_file", "code.search"]
    )

    @model_validator(mode="after")
    def valid_output_range(self):
        if self.min_output_tokens > self.max_output_tokens:
            raise ValueError("minimum_output_exceeds_maximum")
        return self


class HumanNode(StrictModel):
    id: Identifier
    kind: Literal["human_review"]


class ExternalEvaluator(StrictModel):
    model: ModelIdentifier
    execution: Literal["external_after_report_and_rubric_frozen"]
    gold_visible_to_runtime: Literal[False] = False


class TrialConfig(StrictModel):
    system_prompt: Annotated[str, Field(min_length=1, max_length=240)]
    schema_correction_message: ShortText
    evaluator: ExternalEvaluator
    max_model_calls: Annotated[int, Field(strict=True, ge=1, le=60)] = 24
    max_tool_calls: Annotated[int, Field(strict=True, ge=0, le=100)] = 24
    max_tool_turns_per_node: Annotated[int, Field(strict=True, ge=0, le=20)] = 3
    max_total_output_tokens: Annotated[int, Field(strict=True, ge=100, le=200000)] = 50000
    max_usd: Annotated[float, Field(gt=0, le=100)] = 2
    timeout_seconds: Annotated[float, Field(gt=0, le=180)] = 90
    reservation_retry_delays_seconds: Annotated[
        list[Annotated[float, Field(gt=0, le=30)]], Field(max_length=3)
    ] = Field(default_factory=list)
    nodes: Annotated[
        list[Annotated[ModelNode | HumanNode, Field(discriminator="kind")]],
        Field(min_length=5, max_length=20),
    ]

    @model_validator(mode="after")
    def valid_sequence(self):
        if len({node.id for node in self.nodes}) != len(self.nodes):
            raise ValueError("duplicate_node_id")
        if not isinstance(self.nodes[-1], HumanNode) or any(
            isinstance(node, HumanNode) for node in self.nodes[:-1]
        ):
            raise ValueError("only_last_node_must_be_human_review")
        contracts = [node.contract for node in self.nodes if isinstance(node, ModelNode)]
        for required in ("plan", "proposal", "critique", "decision"):
            if contracts.count(required) != 1:
                raise ValueError(f"require_exactly_one_{required}")
        if not (
            contracts.index("plan")
            < contracts.index("proposal")
            < contracts.index("critique")
            < contracts.index("decision")
            == len(contracts) - 1
        ):
            raise ValueError("invalid_contract_order")
        if any(
            contract == "analysis" and index < contracts.index("proposal")
            for index, contract in enumerate(contracts)
        ):
            raise ValueError("analysis_requires_generated_options")
        runtime_families = {
            node.model.split("/", 1)[0] for node in self.nodes if isinstance(node, ModelNode)
        }
        if self.evaluator.model.split("/", 1)[0] in runtime_families:
            raise ValueError("external_evaluator_requires_different_model_family")
        return self
