"""A bounded OpenRouter experiment with local evidence and a human-review stop."""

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
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from langsmith import tracing_context
from pydantic import BaseModel, Field, TypeAdapter, ValidationError, model_validator

from capstone.modules.evaluation.controllers.evidence import (
    TOOL_RESULTS,
    EvidenceError,
    EvidenceStore,
    bounded_bytes,
    build_evidence_server,
    relative_path,
)
from capstone.modules.evaluation.models import (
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

ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"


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


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def recommendation_hash(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def pilot_disclosure() -> dict[str, Any]:
    return {
        "assessment_scope": {
            "kind": "single_case_fix_withheld_pilot",
            "repository_anonymity_claimed": False,
            "public_cve_metadata_policy": "visible_to_all_roles_when_supplied",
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
            "JSON artifacts are durable. The separate engine's PostgreSQL path is unchanged.",
            "Frozen evaluation has no cross-case memory. Existing engine memory is intact.",
            "No production action, approval write, decision register write, or patch execution.",
            "No RAG corpus or RAG evaluation is demonstrated.",
            "No 60+ case benchmark, 30-attack suite, or 20-labelled-case calibration.",
            "No full security suite or judge calibration is demonstrated.",
            "No baseline, ablation, or multi-run experiment is demonstrated.",
            "The external judge runs separately, after the report and expected rubric are frozen.",
            "No evaluator-only data is loaded. Input preparation must keep gold and rubric out.",
            "Quote existence is checked; semantic support and security are not proved.",
            "Explicit evidence gaps are permitted and require human assessment.",
            "Dollar limits use configured rates, not a verified billing quotation.",
            "Usage or charges for failed requests can be unknown.",
            "Public CVE metadata can identify the project. Repository anonymity is not claimed.",
            "A model can recall a known fix. Source isolation cannot remove prior knowledge.",
        ],
    }


def validate_output(
    output: StrictModel, previous: list[StrictModel], evidence: EvidenceStore
) -> None:
    def check(value: Any):
        if isinstance(value, Citation):
            evidence.validate_citation(value)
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
        expected = {item.id for item in critique.objections} if critique else set()
        dispositions = [item.objection_id for item in output.objection_dispositions]
        if set(dispositions) != expected or len(dispositions) != len(expected):
            raise EvidenceError("decision_must_dispose_all_objections_once")


class TrialRunner:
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
                if (
                    error.code != "http_status"
                    or error.details.get("http_status") != 402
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
                if "retry after in-flight requests settle" not in message or attempt == len(delays):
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
                "schema": strict_response_schema(response_type),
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
            "case": self.evidence.case.model_dump(mode="json"),
            "verified_manifest": self.evidence.manifest.model_dump(),
            "source_line_counts": {path: len(lines) for path, lines in self.evidence.lines.items()},
            # Only payloads and contract types cross this boundary, never provenance.
            "unattributed_contributions": state["contributions"],
        }
        messages = [
            {
                "role": "system",
                "content": "\n".join(
                    [
                        self.prompts["__system__"],
                        self.prompts[node.id],
                        json.dumps(
                            {
                                "task": node.task,
                            }
                        ),
                    ]
                ),
            },
            {"role": "user", "content": json.dumps(context, ensure_ascii=False)},
        ]
        corrections = 0
        turns = 0
        final_requested = False
        system_prompt = messages[0]["content"]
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
            if remaining == 0 and not final_requested:
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "The source-read budget for this stage is exhausted. "
                            "Return kind=final now, using only evidence already retrieved. "
                            "State explicit evidence gaps for anything not established. "
                            "Do not request another tool."
                        ),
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
                            "Prioritize targeted searches and relevant line ranges. "
                            "When no tool calls remain, return kind=final "
                            "with explicit evidence gaps; "
                            "do not request another tool."
                        ),
                    }
                )
            )
            content = await self.request(node, messages, final_only=remaining == 0)
            try:
                action = adapter.validate_json(content).response
                if isinstance(action, FinalResponse):
                    validate_output(action.output, self.valid_outputs, self.evidence)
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
                            + json.dumps(self.redact({"validation_issues": issues})),
                        },
                    ]
                )
                continue
            if isinstance(action, FinalResponse):
                contribution = {"contract": node.contract, "output": action.output.model_dump()}
                self.valid_outputs.append(action.output)
                self.completed.append(
                    {"node": node.id, "requested_model": node.model, **contribution}
                )
                self.trace("node_completed", **self.completed[-1])
                return {"contributions": state["contributions"] + [contribution]}
            name = action.call.tool
            if name not in node.allowed_tools:
                raise TrialFailure("tool_not_allowed", node=node.id, tool=name)
            if turns >= self.config.max_tool_turns_per_node:
                raise TrialFailure("node_tool_turn_budget_exhausted", node=node.id)
            if self.tool_calls >= self.config.max_tool_calls:
                raise TrialFailure("tool_call_budget_exhausted")
            turns += 1
            self.tool_calls += 1
            arguments = action.call.arguments.model_dump()
            self.trace("tool_request", node=node.id, tool=name, arguments=arguments)
            started = time.monotonic()
            try:
                result = await tools.call_tool(
                    name, arguments, timeout=self.config.timeout_seconds, raise_on_error=False
                )
            except (ToolError, TimeoutError):
                self.trace(
                    "tool_failure",
                    node=node.id,
                    tool=name,
                    code="mcp_call_failed",
                    latency_seconds=round(time.monotonic() - started, 3),
                )
                raise TrialFailure("mcp_call_failed", tool=name) from None
            data = result.structured_content
            self.trace(
                "tool_response",
                node=node.id,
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
            }:
                raise TrialFailure("evidence_tool_failed", tool=name, reason=parsed.error)
            if parsed.error is not None:
                self.trace("recoverable_tool_error", node=node.id, tool=name, code=parsed.error)
            messages.extend(
                [
                    {"role": "assistant", "content": content},
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "untrusted_tool_result": (
                                    parsed.data.model_dump()
                                    if parsed.data is not None
                                    else {"error": parsed.error}
                                )
                            },
                            ensure_ascii=False,
                        ),
                    },
                ]
            )

    def build_graph(self, tools: Client):
        graph = StateGraph(GraphState)
        for node in self.config.nodes:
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
                    }
                    interrupt(self.review)
                    raise TrialFailure("resume_not_supported")

                graph.add_node(node.id, review)
            else:

                async def step(state: GraphState, configured: ModelNode = node):
                    return await self.execute(configured, state, tools)

                graph.add_node(node.id, step)
        graph.add_edge(START, self.config.nodes[0].id)
        for current, following in zip(self.config.nodes, self.config.nodes[1:]):
            graph.add_edge(current.id, following.id)
        graph.add_edge(self.config.nodes[-1].id, END)
        return graph.compile(checkpointer=InMemorySaver())

    def write_report(self, failure: TrialFailure | None) -> dict[str, Any]:
        report = self.redact(
            {
                "status": "failed" if failure else "awaiting_human_review",
                "evaluation_success": False,
                "security_proven": False,
                **pilot_disclosure(),
                "case": self.evidence.case.model_dump(mode="json"),
                "verified_manifest": self.evidence.manifest.model_dump(),
                "config": self.config.model_dump(),
                "prompt_sha256": {
                    name: hashlib.sha256(text.encode("utf-8")).hexdigest()
                    for name, text in self.prompts.items()
                },
                "completed_outputs": self.completed,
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
    ]:
        relative_path(filename)
        prompt = path.absolute().parent.joinpath(*filename.split("/"))
        prompts[name] = bounded_bytes(prompt, 32000).decode("utf-8")
    return config, prompts


async def run_trial(
    input_dir: Path,
    config_path: Path,
    output_dir: Path,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Run once, preserve all outputs, and stop at the review interrupt. Never resume."""
    output = output_dir.absolute()
    source = input_dir.absolute()
    if output.resolve().is_relative_to(source.resolve()):
        raise TrialFailure("output_must_be_outside_input")
    output.mkdir(parents=True, exist_ok=False)
    runner = None
    try:
        config, prompts = load_config(config_path)
        evidence = EvidenceStore(input_dir)
        key = os.environ.get("CAPSTONE_MODEL_KEY", "")
        if not key.strip():
            raise TrialFailure("missing_model_key")
        async with (
            httpx.AsyncClient(transport=transport, follow_redirects=False, trust_env=False) as http,
            Client(build_evidence_server(evidence)) as tools,
        ):
            runner = TrialRunner(config, prompts, evidence, output, key, http)
            graph = runner.build_graph(tools)
            with tracing_context(enabled=False):
                result = await graph.ainvoke(
                    {"contributions": []},
                    {
                        "configurable": {"thread_id": str(uuid4())},
                        "recursion_limit": len(config.nodes) + 3,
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
