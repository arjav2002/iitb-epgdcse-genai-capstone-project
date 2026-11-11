"""Source-recommendation handlers for the shared configurable graph engine."""

import asyncio
import hashlib
import json
import os
import re
import time
import tomllib
from pathlib import Path
from typing import Annotated, Any, TypedDict
from uuid import uuid4

import httpx
from fastmcp import Client
from fastmcp.exceptions import ToolError
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import interrupt
from langsmith import tracing_context
from pydantic import BaseModel, Field, TypeAdapter, ValidationError, model_validator

from capstone.core.engine import GraphEngine
from capstone.modules.deliberation.models.source import (
    CVE_ID_PATTERN,
    OUTPUT_MODELS,
    Citation,
    Critique,
    Decision,
    FinalResponse,
    HumanNode,
    ModelNode,
    Proposal,
    ResponseEnvelope,
    SpecialistAnalysis,
    StrictModel,
    ToolRequest,
    TrialConfig,
    strict_response_schema,
)
from capstone.modules.tools.controllers.source_evidence import (
    TOOL_RESULTS,
    EvidenceError,
    EvidenceStore,
    bounded_bytes,
    build_evidence_server,
    relative_path,
)

ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
CVE_API = "https://cveawg.mitre.org/api/cve/{}"
FINAL_BUDGET_MESSAGE = (
    "The source-read budget for this stage is exhausted. "
    "Return kind=final now, using only evidence already retrieved. "
    "State explicit evidence gaps for anything not established. "
    "Do not request another tool."
)


class TrialFailure(Exception):
    def __init__(self, code: str, **details: str | int):
        self.code = code
        self.details = details
        super().__init__(code)


class Usage(BaseModel):
    prompt_tokens: Annotated[int, Field(strict=True, ge=0)]
    completion_tokens: Annotated[int, Field(strict=True, ge=0)]
    total_tokens: Annotated[int, Field(strict=True, ge=0)]

    @model_validator(mode="after")
    def consistent(self):
        if self.total_tokens != self.prompt_tokens + self.completion_tokens:
            raise ValueError("inconsistent_usage")
        return self


class Message(BaseModel):
    content: Annotated[str, Field(min_length=1, max_length=524288)]


class Choice(BaseModel):
    message: Message
    finish_reason: str


class ProviderResponse(BaseModel):
    id: Annotated[str, Field(min_length=1, max_length=240)]
    model: Annotated[str, Field(min_length=1, max_length=150)]
    usage: Usage
    choices: Annotated[list[Choice], Field(min_length=1, max_length=1)]


class GraphState(TypedDict):
    contributions: list[dict[str, Any]]
    round_count: int
    revision_context: list[dict[str, Any]]


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def recommendation_hash(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def pilot_disclosure() -> dict[str, Any]:
    return {
        "assessment_scope": {
            "kind": "single_case_cve_repository_pilot",
            "repository_anonymity_claimed": False,
            "public_cve_metadata_policy": "supplied_record_visible_to_all_roles",
            "fix_isolation_claimed": False,
            "full_instructor_compliance_claimed": False,
            "checkpoint_backend": "InMemorySaver",
            "persistent_checkpoint_requirement_met": False,
            "cross_case_memory_enabled": False,
            "production_actions_enabled": False,
            "external_judge_executed": False,
            "rag_evaluation_performed": False,
            "benchmark_or_security_suite_completed": False,
        },
        "limits": [
            "Single-case pilot. Full capstone and instructor compliance are not claimed.",
            "InMemorySaver does not meet the persistent PostgreSQL/SQLite checkpoint requirement.",
            "JSON artifacts are durable. The standard profile's PostgreSQL path is unchanged.",
            "Frozen evaluation has no cross-case memory. Existing engine memory is intact.",
            "No production action, approval write, decision register write, or patch execution.",
            "No RAG corpus or RAG evaluation is demonstrated.",
            "No 60+ case benchmark, 30-attack suite, or 20-labelled-case calibration.",
            "No full security suite or judge calibration is demonstrated.",
            "No baseline, ablation, or multi-run experiment is demonstrated.",
            "The external judge runs separately, after the report and expected rubric are frozen.",
            "No evaluator-only data is loaded. Keep gold patches outside the repository folder.",
            "Quote existence is checked; semantic support and security are not proved.",
            "Explicit evidence gaps are permitted and require human assessment.",
            "Dollar limits use configured rates, not a verified billing quotation.",
            "Usage or charges for failed requests can be unknown.",
            "Public CVE metadata can identify the project. Repository anonymity is not claimed.",
            "The engine passes the supplied CVE record through unchanged. Remove fix details "
            "from it before a historical trial.",
            "A model can recall a known fix. Source isolation cannot remove prior knowledge.",
        ],
    }


def validate_output(
    output: StrictModel,
    previous: list[StrictModel],
    evidence: EvidenceStore,
    *,
    normalize_layout: bool = False,
    normalizations: list[dict[str, Any]] | None = None,
) -> None:
    def check(value: Any):
        if isinstance(value, Citation):
            try:
                evidence.validate_citation(value)
            except EvidenceError as error:
                if not normalize_layout or str(error) != "citation_quote_not_found":
                    raise
                lines = evidence.lines[value.path][value.start_line - 1 : value.end_line]
                canonical_quote = "\n".join(lines)
                expected = [line.strip() for line in lines if line.strip()]
                supplied = [line.strip() for line in value.quote.splitlines() if line.strip()]
                if not expected or expected != supplied or len(canonical_quote) > 4000:
                    raise
                before = value.quote
                value.quote = canonical_quote
                evidence.validate_citation(value)
                if normalizations is not None:
                    normalizations.append(
                        {
                            "path": value.path,
                            "start_line": value.start_line,
                            "end_line": value.end_line,
                            "original_quote": before,
                            "canonical_source_quote": value.quote,
                            "change": (
                                "Leading/trailing line whitespace and blank-line layout only."
                            ),
                        }
                    )
        elif isinstance(value, BaseModel):
            for name in type(value).model_fields:
                check(getattr(value, name))
        elif isinstance(value, list):
            for item in value:
                check(item)

    check(output)
    proposal = next((value for value in previous if isinstance(value, Proposal)), None)
    option_ids = {option.id for option in proposal.options} if proposal else set()
    if isinstance(output, SpecialistAnalysis):
        if any(analysis.option_id not in option_ids for analysis in output.analyses):
            raise EvidenceError("unknown_option_id")
    elif isinstance(output, Critique):
        if any(not set(item.option_ids) <= option_ids for item in output.objections):
            raise EvidenceError("unknown_option_id")
    elif isinstance(output, Decision):
        if (
            set(output.ranked_option_ids) != option_ids
            or len(output.ranked_option_ids) != len(option_ids)
            or output.selected_option_id != output.ranked_option_ids[0]
        ):
            raise EvidenceError("decision_must_rank_all_options_once_and_select_first")
        critique = next((value for value in previous if isinstance(value, Critique)), None)
        if output.request_revision and (
            critique is None or not (critique.objections or critique.evidence_gaps)
        ):
            raise EvidenceError("revision_requires_critic_objection_or_evidence_gap")
        expected = {item.id for item in critique.objections} if critique else set()
        dispositions = [item.objection_id for item in output.objection_dispositions]
        if set(dispositions) != expected or len(dispositions) != len(expected):
            raise EvidenceError("decision_must_dispose_all_objections_once")


class SourceWorkflow:
    def __init__(
        self,
        config: TrialConfig,
        prompts: dict[str, str],
        evidence: EvidenceStore,
        output_dir: Path,
        key: str,
        http: httpx.AsyncClient,
    ):
        self.config = config
        self.prompts = prompts
        self.evidence = evidence
        self.output_dir = output_dir
        self.key = key
        self.http = http
        self.model_calls = 0
        self.tool_calls = 0
        self.output_tokens = 0
        self.estimated_usd = 0.0
        self.completed: list[dict[str, Any]] = []
        self.valid_outputs: list[StrictModel] = []
        self.review: dict[str, Any] | None = None
        self.effective_output_limits: dict[str, int] = {}
        self.restored: dict[str, tuple[StrictModel, dict[str, Any]]] = {}
        self.resume_metadata: dict[str, Any] | None = None
        self.pending_node: dict[str, Any] | None = None
        self.citation_normalizations: list[dict[str, Any]] = []
        self.active_completed: dict[str, dict[str, Any]] = {}
        self.current_round = 0
        self.revision_context: list[dict[str, Any]] = []

    def verify_prompt_hashes(self, node: ModelNode, hashes: dict[str, Any]) -> None:
        keys = [node.id]
        if node.system_prompt is not None:
            keys.append("__system__:" + node.id)
        for key in keys:
            if hashes.get(key) != hashlib.sha256(self.prompts[key].encode("utf-8")).hexdigest():
                raise TrialFailure("resume_node_prompt_mismatch")

    def restore_prefix(self, path: Path, *, restart_pending_node: bool = False) -> None:
        data = bounded_bytes(path.absolute(), 2097152)
        digest = hashlib.sha256(data).hexdigest()
        recorded = bounded_bytes(path.absolute().with_suffix(".sha256"), 128).decode().strip()
        if digest != recorded:
            raise TrialFailure("resume_report_hash_mismatch")
        previous = json.loads(data)
        if not isinstance(previous, dict):
            raise TrialFailure("resume_report_invalid")
        if previous.get("status") != "failed":
            raise TrialFailure("only_failed_trials_can_resume")
        if previous.get("input", {}).get("cve_record_sha256") != self.evidence.cve_record_sha256:
            raise TrialFailure("resume_case_mismatch")
        if previous.get("input", {}).get("repository", {}).get("manifest_sha256") != (
            self.evidence.manifest_sha256
        ):
            raise TrialFailure("resume_source_mismatch")
        entries = previous.get("active_completed_outputs", previous.get("completed_outputs"))
        nodes = [node for node in self.config.execution_nodes if isinstance(node, ModelNode)]
        if not isinstance(entries, list) or not entries or len(entries) > len(nodes):
            raise TrialFailure("resume_prefix_invalid")
        history = previous.get("completed_outputs")
        if not isinstance(history, list) or any(entry not in history for entry in entries):
            raise TrialFailure("resume_prefix_audit_mismatch")
        old_config = previous.get("config")
        if not isinstance(old_config, dict):
            raise TrialFailure("resume_prefix_invalid")
        old_nodes = old_config.get("nodes", [])
        hashes = previous.get("prompt_sha256", {})
        if not isinstance(old_nodes, list) or not isinstance(hashes, dict):
            raise TrialFailure("resume_prefix_invalid")
        if (
            hashes.get("__system__")
            != hashlib.sha256(self.prompts["__system__"].encode("utf-8")).hexdigest()
        ):
            raise TrialFailure("resume_system_prompt_mismatch")
        validated = []
        for index, entry in enumerate(entries):
            node = nodes[index]
            old_node = next(
                (
                    value
                    for value in old_nodes
                    if isinstance(value, dict) and value.get("id") == node.id
                ),
                {},
            )
            if (
                not isinstance(entry, dict)
                or "output" not in entry
                or not isinstance(old_node, dict)
                or any(
                    entry.get(key) != expected
                    for key, expected in {
                        "node": node.id,
                        "contract": node.contract,
                        "requested_model": node.model,
                    }.items()
                )
            ):
                raise TrialFailure("resume_prefix_invalid")
            old_node = ModelNode.model_validate(old_node).model_dump()
            for key, expected in (
                ("id", node.id),
                ("model", node.model),
                ("contract", node.contract),
                ("task", node.task),
                ("allowed_tools", node.allowed_tools),
                ("system_prompt", node.system_prompt),
            ):
                if old_node.get(key) != expected:
                    raise TrialFailure("resume_node_configuration_mismatch")
            self.verify_prompt_hashes(node, hashes)
            output = OUTPUT_MODELS[node.contract].model_validate(entry["output"])
            validate_output(output, validated, self.evidence)
            validated.append(output)
            self.restored[node.id] = (output, entry)
        self.resume_metadata = {
            "source_run": path.parent.name,
            "source_report_sha256": digest,
            "restored_nodes": list(self.restored),
            "usage_policy": "Current usage counts only new requests; source-run usage is separate.",
        }
        round_count = previous.get("round_count", 0)
        if (
            not isinstance(round_count, int)
            or not 0 <= round_count <= self.config.max_revision_rounds
        ):
            raise TrialFailure("resume_round_invalid")
        self.current_round = round_count
        self.revision_context = previous.get("revision_context", [])
        if not isinstance(self.revision_context, list):
            raise TrialFailure("resume_revision_context_invalid")
        prior_normalizations = previous.get("citation_normalizations", [])
        if not isinstance(prior_normalizations, list):
            raise TrialFailure("resume_normalization_metadata_invalid")
        self.citation_normalizations.extend(prior_normalizations)
        pending = previous.get("pending_node")
        if pending is not None and restart_pending_node:
            if not isinstance(pending, dict):
                raise TrialFailure("resume_pending_state_invalid")
            self.resume_metadata["restarted_pending_node"] = pending.get("node")
            pending = None
        if pending is not None:
            if (
                not isinstance(pending, dict)
                or len(entries) >= len(nodes)
                or pending.get("node") != nodes[len(entries)].id
                or pending.get("corrections") not in (0, 1)
                or not isinstance(pending.get("turns"), int)
                or not 0 <= pending["turns"] <= self.config.max_tool_turns_per_node
                or not isinstance(pending.get("messages"), list)
                or len(pending["messages"]) < 2
                or any(
                    not isinstance(message, dict)
                    or message.get("role") not in {"system", "user", "assistant"}
                    or not isinstance(message.get("content"), str)
                    for message in pending["messages"]
                )
            ):
                raise TrialFailure("resume_pending_state_invalid")
            node = nodes[len(entries)]
            old_node = next(
                (
                    value
                    for value in old_nodes
                    if isinstance(value, dict) and value.get("id") == node.id
                ),
                None,
            )
            if old_node is None:
                raise TrialFailure("resume_pending_configuration_mismatch")
            old_node = ModelNode.model_validate(old_node).model_dump()
            if any(
                old_node.get(key) != node.model_dump().get(key)
                for key in (
                    "id",
                    "model",
                    "contract",
                    "task",
                    "allowed_tools",
                    "context_contracts",
                    "summarize_reviews",
                    "proposal_overview",
                    "text_only_handoffs",
                    "system_prompt",
                )
            ):
                raise TrialFailure("resume_pending_configuration_mismatch")
            self.verify_prompt_hashes(node, hashes)
            self.pending_node = pending
            self.resume_metadata["pending_node"] = node.id
        self.trace("resume_prefix_validated", **self.resume_metadata)

    def citation_feedback(self, output: Any) -> list[dict[str, Any]]:
        issues = []

        def check(value: Any):
            if isinstance(value, Citation):
                try:
                    self.evidence.validate_citation(value)
                except EvidenceError as error:
                    lines = self.evidence.lines.get(value.path, [])
                    start = value.start_line - 1
                    issues.append(
                        {
                            "code": str(error),
                            "path": value.path,
                            "requested_range": [value.start_line, value.end_line],
                            "untrusted_source_lines": [
                                {"number": index + 1, "text": lines[index][:500]}
                                for index in range(start, min(start + 10, len(lines)))
                            ],
                        }
                    )
            elif isinstance(value, BaseModel):
                for field in type(value).model_fields:
                    check(getattr(value, field))
            elif isinstance(value, list):
                for item in value:
                    check(item)

        check(output)
        return issues[:12]

    async def evidence_call(
        self, tools: Client, name: str, arguments: dict[str, Any], origin: str
    ) -> dict[str, Any]:
        if self.tool_calls >= self.config.max_tool_calls:
            raise TrialFailure("tool_call_budget_exhausted")
        self.tool_calls += 1
        self.trace("tool_request", node=origin, tool=name, arguments=arguments)
        started = time.monotonic()
        try:
            result = await tools.call_tool(
                name, arguments, timeout=self.config.timeout_seconds, raise_on_error=False
            )
        except (ToolError, TimeoutError):
            self.trace("tool_failure", node=origin, tool=name, code="mcp_call_failed")
            raise TrialFailure("mcp_call_failed", tool=name) from None
        data = result.structured_content
        self.trace(
            "tool_response",
            node=origin,
            tool=name,
            result=data,
            latency_seconds=round(time.monotonic() - started, 3),
        )
        if result.is_error or data is None:
            raise TrialFailure("evidence_tool_failed", tool=name)
        try:
            parsed = TOOL_RESULTS[name].model_validate(data)
        except ValidationError:
            raise TrialFailure("invalid_mcp_response", tool=name) from None
        if parsed.error is not None and parsed.error not in {
            "line_range_outside_file",
            "tool_response_too_large",
            "path_not_in_manifest",
        }:
            raise TrialFailure("evidence_tool_failed", tool=name, reason=parsed.error)
        if parsed.error is not None:
            self.trace("recoverable_tool_error", node=origin, tool=name, code=parsed.error)
        return parsed.data.model_dump() if parsed.data is not None else {"error": parsed.error}

    def redact(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {name: self.redact(item) for name, item in value.items()}
        if isinstance(value, list):
            return [self.redact(item) for item in value]
        if isinstance(value, str):
            text = value.replace(self.key, "[REDACTED]") if self.key else value
            text = re.sub(r"\bsk-[A-Za-z0-9_-]{12,}", "[REDACTED]", text)
            return re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~-]+", "Bearer [REDACTED]", text)
        return value

    def trace(self, event: str, **data: Any) -> None:
        record = self.redact({"event": event, **data})
        with (self.output_dir / "trace.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")

    async def request(
        self, node: ModelNode, messages: list[dict[str, str]], *, final_only: bool = False
    ) -> str:
        delays = self.config.reservation_retry_delays_seconds
        attempt = 0
        token_limit_adjusted = False
        max_tokens = self.effective_output_limits.get(node.id, node.max_output_tokens)
        while True:
            try:
                return await self._request_once(
                    node, messages, final_only=final_only, max_output_tokens=max_tokens
                )
            except TrialFailure as error:
                message = str(error.details.get("provider_error_message", "")).casefold()
                credit_verification_pending = (
                    error.details.get("http_status") == 429
                    and "could not verify available credits" in message
                    and "retry shortly" in message
                )
                if (
                    error.code != "http_status"
                    or (error.details.get("http_status") != 402 and not credit_verification_pending)
                    or self.model_calls >= self.config.max_model_calls
                ):
                    raise
                allowance = re.search(
                    r"you requested up to (\d+) tokens, but can only afford (\d+)", message
                )
                if allowance and not token_limit_adjusted:
                    requested, affordable = map(int, allowance.groups())
                    adjusted = affordable * 9 // 10
                    if requested == max_tokens and node.min_output_tokens <= adjusted < max_tokens:
                        self.trace(
                            "token_reservation_adjusted",
                            node=node.id,
                            previous_max_output_tokens=max_tokens,
                            effective_max_output_tokens=adjusted,
                            configured_min_output_tokens=node.min_output_tokens,
                        )
                        max_tokens = adjusted
                        self.effective_output_limits[node.id] = adjusted
                        token_limit_adjusted = True
                        continue
                if (
                    "retry after in-flight requests settle" not in message
                    and not credit_verification_pending
                ) or attempt == len(delays):
                    raise
                self.trace(
                    "reservation_retry_scheduled",
                    node=node.id,
                    attempt=attempt + 1,
                    delay_seconds=delays[attempt],
                )
                await asyncio.sleep(delays[attempt])
                attempt += 1

    async def _request_once(
        self,
        node: ModelNode,
        messages: list[dict[str, str]],
        *,
        final_only: bool = False,
        max_output_tokens: int,
    ) -> str:
        messages = [dict(message) for message in messages]
        messages[0]["content"] = (
            f"Output budget: {max_output_tokens} tokens. Keep the JSON concise.\n"
            + messages[0]["content"]
        )
        if self.model_calls >= self.config.max_model_calls:
            raise TrialFailure("model_call_budget_exhausted")
        if self.output_tokens + max_output_tokens > self.config.max_total_output_tokens:
            raise TrialFailure("output_token_budget_exhausted")
        # A byte count deliberately overestimates text tokens. Add message framing headroom.
        upper_prompt_tokens = len(canonical(messages)) + 4096
        reserved_usd = (
            upper_prompt_tokens * node.input_usd_per_million
            + max_output_tokens * node.output_usd_per_million
        ) / 1_000_000
        if self.estimated_usd + reserved_usd > self.config.max_usd:
            raise TrialFailure("dollar_budget_exhausted")
        self.model_calls += 1
        call_id = self.model_calls
        response_type = (
            ResponseEnvelope[FinalResponse[OUTPUT_MODELS[node.contract]]]
            if final_only
            else ResponseEnvelope[ToolRequest | FinalResponse[OUTPUT_MODELS[node.contract]]]
        )
        response_format = {
            "type": "json_schema",
            "json_schema": {
                "name": "trial_response",
                "strict": True,
                "schema": strict_response_schema(
                    response_type,
                    citations_available=not (
                        node.contract == "decision"
                        and node.text_only_handoffs
                        and not node.allowed_tools
                    ),
                ),
            },
        }
        self.trace(
            "model_request",
            call_id=call_id,
            node=node.id,
            requested_model=node.model,
            temperature=0,
            max_output_tokens=max_output_tokens,
            configured_max_output_tokens=node.max_output_tokens,
            response_format=response_format,
            messages=messages,
        )
        started = time.monotonic()
        try:
            response = await self.http.post(
                ENDPOINT,
                headers={"Authorization": f"Bearer {self.key}"},
                json={
                    "model": node.model,
                    "temperature": 0,
                    "max_tokens": max_output_tokens,
                    "response_format": response_format,
                    "messages": messages,
                    "plugins": [],
                    "provider": {"allow_fallbacks": False, "require_parameters": True},
                    "stream": False,
                },
                timeout=self.config.timeout_seconds,
            )
        except httpx.TimeoutException:
            self.trace(
                "model_failure",
                call_id=call_id,
                code="http_timeout",
                latency_seconds=round(time.monotonic() - started, 3),
            )
            raise TrialFailure("http_timeout") from None
        except httpx.RequestError:
            self.trace(
                "model_failure",
                call_id=call_id,
                code="http_transport_error",
                latency_seconds=round(time.monotonic() - started, 3),
            )
            raise TrialFailure("http_transport_error") from None
        metadata = {
            "call_id": call_id,
            "node": node.id,
            "requested_model": node.model,
            "latency_seconds": round(time.monotonic() - started, 3),
            "http_status": response.status_code,
            "http_request_id": response.headers.get("x-request-id"),
        }
        if len(response.content) > 1048576:
            self.trace("model_failure", **metadata, code="provider_response_too_large")
            raise TrialFailure("provider_response_too_large")
        if not response.is_success:
            details: dict[str, str | int] = {"http_status": response.status_code}
            try:
                body = response.json()
            except json.JSONDecodeError:
                body = None
            error = body.get("error") if isinstance(body, dict) else None
            if isinstance(error, dict):
                if isinstance(error.get("message"), str):
                    details["provider_error_message"] = error["message"][:2000]
                if isinstance(error.get("code"), (int, str)):
                    details["provider_error_code"] = str(error["code"])[:120]
            self.trace(
                "model_failure",
                **metadata,
                code="http_status",
                **{key: value for key, value in details.items() if key != "http_status"},
            )
            raise TrialFailure("http_status", **details)
        try:
            result = ProviderResponse.model_validate_json(response.content)
        except ValidationError:
            self.trace("model_failure", **metadata, code="invalid_provider_response")
            raise TrialFailure("invalid_provider_response") from None
        self.output_tokens += result.usage.completion_tokens
        self.estimated_usd += (
            result.usage.prompt_tokens * node.input_usd_per_million
            + result.usage.completion_tokens * node.output_usd_per_million
        ) / 1_000_000
        self.trace(
            "model_response",
            **metadata,
            returned_model=result.model,
            request_id=result.id,
            usage=result.usage.model_dump(),
            content=result.choices[0].message.content,
            finish_reason=result.choices[0].finish_reason,
        )
        if result.model != node.model:
            raise TrialFailure("returned_model_mismatch")
        if result.choices[0].finish_reason != "stop":
            raise TrialFailure("model_output_not_complete")
        if (
            self.output_tokens > self.config.max_total_output_tokens
            or result.usage.completion_tokens > max_output_tokens
            or self.estimated_usd > self.config.max_usd
        ):
            raise TrialFailure("provider_usage_exceeded_budget")
        return result.choices[0].message.content

    async def execute(
        self, node: ModelNode, state: GraphState, tools: Client
    ) -> dict[str, list[dict[str, Any]]]:
        contract = OUTPUT_MODELS[node.contract]
        adapter = TypeAdapter(
            ResponseEnvelope[
                Annotated[ToolRequest | FinalResponse[contract], Field(discriminator="kind")]
            ]
        )
        context = {
            "cve_record": self.evidence.cve_record,
            "repository": {
                key: value
                for key, value in self.evidence.summary().items()
                if key in {"text_file_count", "top_level_entries"}
            },
            # Only payloads and contract types cross this boundary, never provenance.
            "unattributed_contributions": [
                contribution
                for contribution in state["contributions"]
                if node.context_contracts is None
                or contribution["contract"] in node.context_contracts
            ],
        }
        projected = []
        for contribution in context["unattributed_contributions"]:
            output = contribution["output"]
            if node.summarize_reviews and contribution["contract"] == "analysis":
                output = {"conclusion": output["conclusion"]}
            elif node.proposal_overview and contribution["contract"] == "proposal":
                output = {
                    "options": [
                        {key: option[key] for key in ("id", "name", "change", "residual_risks")}
                        for option in output["options"]
                    ]
                }
            projected.append({"contract": contribution["contract"], "output": output})
        context["unattributed_contributions"] = projected
        if node.text_only_handoffs:

            def brief(value: Any) -> Any:
                if isinstance(value, dict):
                    if {"text", "citations", "evidence_gaps"} <= value.keys():
                        return {"text": value["text"], "evidence_gaps": value["evidence_gaps"]}
                    return {key: brief(item) for key, item in value.items()}
                if isinstance(value, list):
                    return [brief(item) for item in value]
                return value

            context["unattributed_contributions"] = brief(projected)
        if not node.allowed_tools:
            context.pop("repository")
        if node.contract == "proposal" and state.get("revision_context"):
            context["revision_context"] = state["revision_context"]
        if node.contract == "decision":
            context["revision_budget"] = {
                "current_round": state.get("round_count", 0),
                "maximum_revision_rounds": self.config.max_revision_rounds,
            }
        messages = [
            {
                "role": "system",
                "content": "\n".join(
                    [
                        self.prompts.get("__system__:" + node.id, self.prompts["__system__"]),
                        self.prompts[node.id],
                        json.dumps(
                            {
                                "task": node.task,
                            }
                        ),
                    ]
                ),
            },
            {"role": "user", "content": canonical(context).decode("utf-8")},
        ]
        corrections = 0
        turns = 0
        final_requested = False
        system_prompt = messages[0]["content"]
        if self.pending_node is not None and self.pending_node["node"] == node.id:
            pending = self.pending_node
            if json.loads(pending["messages"][1]["content"]) != context:
                raise TrialFailure("resume_pending_context_mismatch")
            messages = [messages[0], *pending["messages"][1:]]
            deduplicated = []
            for message in messages:
                if message["role"] == "user" and message["content"] == FINAL_BUDGET_MESSAGE:
                    if not node.allowed_tools:
                        continue
                    if final_requested:
                        continue
                    final_requested = True
                deduplicated.append(message)
            messages = deduplicated
            corrections = pending["corrections"]
            turns = pending["turns"]
            if corrections:
                for message in reversed(messages):
                    if message["role"] == "assistant":
                        try:
                            previous_action = adapter.validate_json(message["content"]).response
                        except ValidationError:
                            self.trace("resume_feedback_unavailable", node=node.id)
                            break
                        if isinstance(previous_action, FinalResponse):
                            feedback = self.citation_feedback(previous_action.output)
                            if feedback:
                                messages.append(
                                    {
                                        "role": "user",
                                        "content": (
                                            "Correct the cited fields using these source lines. "
                                            "Use exact single-line substrings; "
                                            "no ellipses or invented "
                                            "indentation. Keep source ranges accurate.\n"
                                            + json.dumps({"citation_issues": feedback})
                                        ),
                                    }
                                )
                        break
        while True:
            remaining = max(
                0,
                min(
                    self.config.max_tool_turns_per_node - turns,
                    self.config.max_tool_calls - self.tool_calls,
                ),
            )
            if not node.allowed_tools:
                remaining = 0
            if remaining == 0 and not final_requested and node.allowed_tools:
                messages.append(
                    {
                        "role": "user",
                        "content": FINAL_BUDGET_MESSAGE,
                    }
                )
                final_requested = True
            messages[0]["content"] = (
                system_prompt
                + "\n"
                + json.dumps(
                    {
                        "allowed_tools": node.allowed_tools if remaining else [],
                        "remaining_tool_calls_for_this_stage": remaining,
                        "budget_instruction": (
                            (
                                "Prioritize targeted searches and relevant line ranges. "
                                "When no tool calls remain, return kind=final "
                                "with explicit evidence gaps; do not request another tool."
                            )
                            if node.allowed_tools
                            else "Return final output. No tools are permitted."
                        ),
                    }
                )
            )
            self.pending_node = {
                "node": node.id,
                "messages": messages,
                "corrections": corrections,
                "turns": turns,
                "final_requested": final_requested,
            }
            content = await self.request(node, messages, final_only=remaining == 0)
            try:
                action = adapter.validate_json(content).response
                if isinstance(action, FinalResponse):
                    changes: list[dict[str, Any]] = []
                    validate_output(
                        action.output,
                        self.valid_outputs,
                        self.evidence,
                        normalize_layout=self.config.normalize_citation_layout,
                        normalizations=changes,
                    )
                    for change in changes:
                        self.trace("citation_layout_normalized", node=node.id, **change)
                    self.citation_normalizations.extend(changes)
            except (ValidationError, EvidenceError) as error:
                code = str(error) if isinstance(error, EvidenceError) else "schema_invalid"
                self.trace("output_validation_failure", node=node.id, code=code)
                if corrections == 1:
                    raise TrialFailure(
                        "output_validation_failed", node=node.id, reason=code
                    ) from None
                corrections += 1
                issues = (
                    [
                        {
                            "location": list(issue["loc"]),
                            "message": issue["msg"][:500],
                        }
                        for issue in error.errors(include_input=False, include_url=False)[:30]
                    ]
                    if isinstance(error, ValidationError)
                    else []
                )
                messages.extend(
                    [
                        {"role": "assistant", "content": content},
                        {
                            "role": "user",
                            "content": self.config.schema_correction_message.replace("{code}", code)
                            + "\n"
                            + json.dumps(
                                self.redact(
                                    {
                                        "validation_issues": issues,
                                        "citation_issues": (
                                            self.citation_feedback(action.output)
                                            if isinstance(error, EvidenceError)
                                            and isinstance(action, FinalResponse)
                                            else []
                                        ),
                                    }
                                )
                            ),
                        },
                    ]
                )
                continue
            if isinstance(action, FinalResponse):
                self.pending_node = None
                contribution = {"contract": node.contract, "output": action.output.model_dump()}
                self.valid_outputs.append(action.output)
                self.completed.append(
                    {
                        "node": node.id,
                        "requested_model": node.model,
                        "round": self.current_round,
                        **contribution,
                    }
                )
                self.active_completed[node.id] = self.completed[-1]
                self.trace("node_completed", **self.completed[-1])
                return {"contributions": state["contributions"] + [contribution]}
            name = action.call.tool
            if name not in node.allowed_tools:
                raise TrialFailure("tool_not_allowed", node=node.id, tool=name)
            if turns >= self.config.max_tool_turns_per_node:
                raise TrialFailure("node_tool_turn_budget_exhausted", node=node.id)
            turns += 1
            arguments = action.call.arguments.model_dump()
            tool_result = await self.evidence_call(tools, name, arguments, node.id)
            messages.extend(
                [
                    {"role": "assistant", "content": content},
                    {
                        "role": "user",
                        "content": json.dumps(
                            {"untrusted_tool_result": tool_result},
                            ensure_ascii=False,
                        ),
                    },
                ]
            )

    def build_engine(self, tools: Client) -> GraphEngine:
        handlers = {}
        for node in self.config.execution_nodes:
            if isinstance(node, HumanNode):

                def review(state: GraphState):
                    options = next(
                        value.options for value in self.valid_outputs if isinstance(value, Proposal)
                    )
                    decision = next(
                        value for value in self.valid_outputs if isinstance(value, Decision)
                    )
                    recommendation = self.redact(
                        {
                            "options": [option.model_dump() for option in options],
                            "decision": decision.model_dump(),
                        }
                    )
                    self.review = {
                        "status": "awaiting_human_review",
                        "recommendation_hash": recommendation_hash(recommendation),
                        "recommendation": recommendation,
                        "security_proven": False,
                        "unresolved_revision_request": decision.request_revision,
                        "revision_rounds": self.current_round,
                        "revision_limit_reached": (
                            decision.request_revision
                            and self.current_round >= self.config.max_revision_rounds
                        ),
                    }
                    interrupt(self.review)
                    raise TrialFailure("resume_not_supported")

                handlers[node.id] = review
            else:

                async def step(state: GraphState, configured: ModelNode = node):
                    if configured.id in self.restored:
                        output, entry = self.restored.pop(configured.id)
                        self.valid_outputs.append(output)
                        self.completed.append({**entry, "restored": True})
                        self.active_completed[configured.id] = self.completed[-1]
                        self.trace("node_restored", **self.completed[-1])
                        return {
                            "contributions": state["contributions"]
                            + [{"contract": configured.contract, "output": output.model_dump()}]
                        }
                    return await self.execute(configured, state, tools)

                handlers[node.id] = step
        decision_node = next(
            node.id
            for node in self.config.nodes
            if isinstance(node, ModelNode) and node.contract == "decision"
        )

        def revision(state: GraphState):
            self.current_round += 1
            self.revision_context = state["contributions"]
            retained = [
                value for value in self.valid_outputs if isinstance(value, OUTPUT_MODELS["plan"])
            ]
            self.valid_outputs = retained
            self.active_completed = {
                key: value
                for key, value in self.active_completed.items()
                if value["contract"] == "plan"
            }
            self.trace("revision_started", round=self.current_round)
            return {
                "contributions": [
                    {"contract": "plan", "output": value.model_dump()} for value in retained
                ],
                "round_count": self.current_round,
                "revision_context": self.revision_context,
            }

        def after_decision(state: GraphState):
            decision = next(value for value in self.valid_outputs if isinstance(value, Decision))
            return (
                "revise"
                if decision.request_revision
                and self.current_round < self.config.max_revision_rounds
                else "review"
            )

        revision_node = next(node for node in self.config.graph.nodes if node.kind == "revision")
        handlers[revision_node.name] = revision
        return GraphEngine(
            self.config.graph,
            GraphState,
            handlers,
            checkpointer=InMemorySaver(),
            routers={decision_node: after_decision},
        )

    def input_record(self) -> dict[str, Any]:
        return {
            "cve_id": self.evidence.cve_id,
            "cve_record_sha256": self.evidence.cve_record_sha256,
            "cve_record": self.evidence.cve_record,
            "repository": self.evidence.summary(),
        }

    def write_report(self, failure: TrialFailure | None) -> dict[str, Any]:
        report = self.redact(
            {
                "status": "failed" if failure else "awaiting_human_review",
                "evaluation_success": False,
                "security_proven": False,
                **pilot_disclosure(),
                "input": self.input_record(),
                "config": self.config.model_dump(),
                "prompt_sha256": {
                    name: hashlib.sha256(text.encode("utf-8")).hexdigest()
                    for name, text in self.prompts.items()
                },
                "completed_outputs": self.completed,
                "active_completed_outputs": list(self.active_completed.values()),
                "round_count": self.current_round,
                "revision_context": self.revision_context,
                "resume": self.resume_metadata,
                "pending_node": self.pending_node,
                "citation_normalizations": self.citation_normalizations,
                "review": self.review,
                "failure": {"code": failure.code, **failure.details} if failure else None,
                "usage": {
                    "model_calls": self.model_calls,
                    "tool_calls": self.tool_calls,
                    "total_output_tokens": self.output_tokens,
                    "estimated_usd": round(self.estimated_usd, 8),
                },
            }
        )
        data = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
        with (self.output_dir / "report.json").open("xb") as stream:
            stream.write(data)
        with (self.output_dir / "report.sha256").open("x", encoding="ascii") as stream:
            stream.write(hashlib.sha256(data).hexdigest() + "\n")
        return report


def load_config(path: Path) -> tuple[TrialConfig, dict[str, str]]:
    config = TrialConfig.model_validate(
        tomllib.loads(bounded_bytes(path.absolute(), 65536).decode())
    )
    prompts = {}
    for name, filename in [
        ("__system__", config.system_prompt),
        *((node.id, node.prompt) for node in config.nodes if isinstance(node, ModelNode)),
        *(
            ("__system__:" + node.id, node.system_prompt)
            for node in config.nodes
            if isinstance(node, ModelNode) and node.system_prompt is not None
        ),
    ]:
        relative_path(filename)
        prompt = path.absolute().parent.joinpath(*filename.split("/"))
        prompts[name] = bounded_bytes(prompt, 32000).decode("utf-8")
    return config, prompts


async def fetch_cve_record(
    cve_id: str,
    destination: Path,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    limit: int = 1048576,
) -> Path:
    """Save the official CVE Services record byte for byte; nothing is rewritten."""
    if not re.fullmatch(CVE_ID_PATTERN, cve_id):
        raise TrialFailure("invalid_cve_id")
    data = bytearray()
    async with (
        httpx.AsyncClient(
            transport=transport, follow_redirects=False, trust_env=False, timeout=30
        ) as http,
        http.stream("GET", CVE_API.format(cve_id), headers={"accept": "application/json"}) as reply,
    ):
        if reply.status_code != 200:
            raise TrialFailure("cve_fetch_failed", status=reply.status_code)
        async for chunk in reply.aiter_bytes():
            data.extend(chunk)
            if len(data) > limit:
                raise TrialFailure("cve_record_too_large")
    with destination.open("xb") as stream:
        stream.write(bytes(data))
    return destination


async def run_source_case(
    cve: Path | str,
    repository: Path,
    config_path: Path,
    output_dir: Path,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resume_report: Path | None = None,
    restart_pending_node: bool = False,
) -> dict[str, Any]:
    """Run one raw CVE record against one repository folder; stop at review, never approve."""
    output = output_dir.absolute()
    if restart_pending_node and resume_report is None:
        raise TrialFailure("restart_requires_resume_report")
    source = repository.absolute()
    if output.resolve().is_relative_to(source.resolve()):
        raise TrialFailure("output_must_be_outside_input")
    output.mkdir(parents=True, exist_ok=False)
    runner = None
    try:
        config, prompts = load_config(config_path)
        if isinstance(cve, str) and re.fullmatch(CVE_ID_PATTERN, cve):
            cve = await fetch_cve_record(
                cve,
                output / "cve-record.json",
                transport=transport,
                limit=config.repository.max_cve_record_bytes,
            )
        evidence = EvidenceStore(Path(cve), source, config.repository)
        with (output / "manifest.json").open("xb") as stream:
            stream.write(canonical(evidence.manifest.model_dump()) + b"\n")
        key = os.environ.get("CAPSTONE_MODEL_KEY", "")
        if not key.strip():
            raise TrialFailure("missing_model_key")
        async with (
            httpx.AsyncClient(transport=transport, follow_redirects=False, trust_env=False) as http,
            Client(build_evidence_server(evidence)) as tools,
        ):
            runner = SourceWorkflow(config, prompts, evidence, output, key, http)
            if resume_report is not None:
                runner.restore_prefix(resume_report, restart_pending_node=restart_pending_node)
            engine = runner.build_engine(tools)
            with tracing_context(enabled=False):
                result = await engine.invoke(
                    {
                        "contributions": [],
                        "round_count": runner.current_round,
                        "revision_context": runner.revision_context,
                    },
                    {
                        "configurable": {"thread_id": str(uuid4())},
                        "recursion_limit": (
                            (len(config.nodes) + 1) * (config.max_revision_rounds + 1) + 3
                        ),
                    },
                )
            if not result.get("__interrupt__") or not runner.review:
                raise TrialFailure("missing_human_review_interrupt")
    except (
        TrialFailure,
        EvidenceError,
        ValidationError,
        OSError,
        UnicodeError,
        httpx.HTTPError,
        tomllib.TOMLDecodeError,
    ) as error:
        failure = (
            error
            if isinstance(error, TrialFailure)
            else TrialFailure(
                str(error) if isinstance(error, EvidenceError) else type(error).__name__
            )
        )
        if runner is not None:
            if failure.code not in {"http_status", "http_timeout", "http_transport_error"}:
                runner.pending_node = None
            runner.trace("trial_failed", code=failure.code, **failure.details)
            return runner.write_report(failure)
        report = {
            "status": "failed",
            "evaluation_success": False,
            "security_proven": False,
            **pilot_disclosure(),
            "failure": {"code": failure.code},
            "completed_outputs": [],
        }
        data = json.dumps(report, indent=2).encode() + b"\n"
        with (output / "report.json").open("xb") as stream:
            stream.write(data)
        with (output / "report.sha256").open("x", encoding="ascii") as stream:
            stream.write(hashlib.sha256(data).hexdigest() + "\n")
        return report
    return runner.write_report(None)
