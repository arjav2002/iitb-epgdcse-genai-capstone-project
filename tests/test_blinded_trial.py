"""Offline tests. All fixture files stay inside this worktree."""

import copy
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastmcp import Client
from langsmith.run_helpers import get_tracing_context
from pydantic import ValidationError

from capstone import cli
from capstone.modules.deliberation.models.source import (
    OUTPUT_MODELS,
    Critique,
    Decision,
    FinalResponse,
    ListArguments,
    Proposal,
    ReadArguments,
    ResponseEnvelope,
    SearchArguments,
    ToolRequest,
    TrialConfig,
    strict_response_schema,
)
from capstone.modules.deliberation.services.source_workflow import (
    ENDPOINT,
    TrialFailure,
    load_config,
    recommendation_hash,
    validate_output,
)
from capstone.modules.evaluation.services.trial import run_trial
from capstone.modules.tools.controllers.source_evidence import (
    EvidenceError,
    EvidenceStore,
    build_evidence_server,
    load_cve_record,
    relative_path,
)

ROOT = Path(__file__).resolve().parents[1]
KEY = "sk-test-secret-never-persist-123456"
SOURCE = "def check(value):\n    return value == 'safe'\n"


def cve_record(cve_id="CVE-2099-12345", description=None):
    """A CVE JSON 5 shaped record, as published; the engine must pass it through unchanged."""
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2",
        "cveMetadata": {
            "cveId": cve_id,
            "state": "PUBLISHED",
            "datePublished": "2099-01-02T00:00:00.000Z",
        },
        "containers": {
            "cna": {
                "title": "Synthetic guard weakness",
                "descriptions": [
                    {
                        "lang": "en",
                        "value": description
                        or "A synthetic public description: the guard can accept unwanted input.",
                    }
                ],
                "problemTypes": [
                    {"descriptions": [{"lang": "en", "type": "CWE", "cweId": "CWE-20"}]}
                ],
                "affected": [
                    {
                        "vendor": "example",
                        "product": "guard",
                        "versions": [{"version": "1.0", "lessThan": "1.3", "status": "affected"}],
                    }
                ],
                "references": [{"url": "https://example.invalid/advisory"}],
            }
        },
    }


@pytest.fixture
def trial_files(monkeypatch):
    root = ROOT / "tests" / f".trial-test-{uuid4().hex}"
    source = root / "repo"
    source.mkdir(parents=True)
    (source / "module.py").write_text(SOURCE, encoding="utf-8", newline="\n")
    (root / "cve.json").write_text(json.dumps(cve_record(), indent=2), encoding="utf-8")
    (root / "evaluator").mkdir()
    (root / "evaluator" / "held-out.txt").write_text("NOT FOR MODELS", encoding="utf-8")
    config = (ROOT / "configs" / "trial.toml").read_text(encoding="utf-8")
    (root / "config.toml").write_text(config, encoding="utf-8")
    shutil.copytree(ROOT / "configs" / "trial-prompts", root / "trial-prompts")
    monkeypatch.setenv("CAPSTONE_MODEL_KEY", KEY)
    try:
        yield root
    finally:
        for attempt in range(5):
            try:
                shutil.rmtree(root)
                break
            except PermissionError as error:
                if getattr(error, "winerror", None) != 32 or attempt == 4:
                    raise
                time.sleep(0.1)


def claim(text="The guard compares its input.", *, gap=False):
    return {
        "text": text,
        "citations": []
        if gap
        else [{"path": "module.py", "start_line": 1, "end_line": 2, "quote": "return value"}],
        "evidence_gaps": ["This property needs a proposed test."] if gap else [],
    }


def proposal():
    return {
        "options": [
            {
                "id": name,
                "name": name.replace("-", " ").title(),
                **{
                    field: claim(gap=field in {"cost_tradeoffs", "proposed_validation"})
                    for field in (
                        "change",
                        "security_benefit",
                        "compatibility_tradeoffs",
                        "availability_tradeoffs",
                        "cost_tradeoffs",
                        "residual_risks",
                        "proposed_validation",
                    )
                },
            }
            for name in ("strict-guard", "caller-boundary", "disable-entry")
        ]
    }


def critique(with_objection=True):
    return {
        "no_substantiated_flaw": not with_objection,
        "objections": [
            {"id": "caller-contract-gap", "option_ids": ["strict-guard"], "claim": claim()}
        ]
        if with_objection
        else [],
        "evidence_gaps": ["The corpus has no caller integration tests."],
    }


def decision(with_objection=True):
    return {
        "ranked_option_ids": ["strict-guard", "caller-boundary", "disable-entry"],
        "selected_option_id": "strict-guard",
        "rationale": claim(),
        "objection_dispositions": [
            {"objection_id": "caller-contract-gap", "disposition": "unresolved", "reason": claim()}
        ]
        if with_objection
        else [],
        "residual_risks": [claim(gap=True)],
        "evidence_gaps": ["Caller behavior needs validation."],
    }


def outputs(with_objection=True):
    analysis = {
        "analyses": [{"option_id": "strict-guard", "findings": [claim()]}],
        "conclusion": claim(),
    }
    values = [
        {"tasks": ["Read the guard."], "evidence_needed": ["The supplied source."]},
        proposal(),
        analysis,
        analysis,
        analysis,
        critique(with_objection),
        decision(with_objection),
    ]
    return [{"kind": "final", "output": value} for value in values]


def provider(request, action, *, model=None, tokens=50, finish="stop"):
    body = json.loads(request.content)
    return httpx.Response(
        200,
        headers={"x-request-id": "transport-request-1"},
        json={
            "id": "provider-request-1",
            "model": model or body["model"],
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": tokens,
                "total_tokens": 100 + tokens,
            },
            "choices": [
                {"message": {"content": json.dumps({"response": action})}, "finish_reason": finish}
            ],
        },
    )


async def run(root, actions, *, output="output", resume_report=None):
    requests = []

    def handle(request):
        requests.append(json.loads(request.content))
        assert get_tracing_context()["enabled"] is False
        assert str(request.url) == ENDPOINT
        assert request.headers["authorization"] == f"Bearer {KEY}"
        assert json.loads(request.content)["temperature"] == 0
        assert json.loads(request.content)["plugins"] == []
        assert "tools" not in json.loads(request.content)
        return provider(request, actions.pop(0))

    report = await run_trial(
        root / "cve.json",
        root / "repo",
        root / "config.toml",
        root / output,
        transport=httpx.MockTransport(handle),
        resume_report=resume_report,
    )
    return report, requests


@pytest.mark.parametrize("with_objection", [True, False])
async def test_whole_graph_tools_attribution_hash_and_interrupt(
    trial_files, with_objection, monkeypatch
):
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    actions = outputs(with_objection)
    actions[0:0] = [
        {"kind": "tool_call", "call": {"tool": "code.list_files", "arguments": {}}},
        {
            "kind": "tool_call",
            "call": {"tool": "code.read_file", "arguments": {"path": "module.py"}},
        },
        {
            "kind": "tool_call",
            "call": {"tool": "code.search", "arguments": {"query": "return", "limit": 1}},
        },
    ]
    report, requests = await run(trial_files, actions)
    assert report["status"] == "awaiting_human_review", report["failure"]
    assert report["evaluation_success"] is False
    assert report["security_proven"] is False
    scope = report["assessment_scope"]
    assert scope["kind"] == "single_case_cve_repository_pilot"
    assert scope["repository_anonymity_claimed"] is False
    assert scope["public_cve_metadata_policy"] == "supplied_record_visible_to_all_roles"
    assert scope["fix_isolation_claimed"] is False
    assert scope["checkpoint_backend"] == "InMemorySaver"
    for field in (
        "full_instructor_compliance_claimed",
        "persistent_checkpoint_requirement_met",
        "cross_case_memory_enabled",
        "production_actions_enabled",
        "external_judge_executed",
        "rag_evaluation_performed",
        "benchmark_or_security_suite_completed",
    ):
        assert scope[field] is False
    limits = " ".join(report["limits"])
    for required in ("PostgreSQL/SQLite", "RAG", "60+", "30-attack", "20-labelled", "calibration"):
        assert required in limits
    assert "Repository anonymity is not claimed." in limits
    evaluator = report["config"]["evaluator"]
    assert evaluator["model"] == "google/gemini-3.1-flash-lite"
    assert evaluator["execution"] == "external_after_report_and_rubric_frozen"
    assert evaluator["gold_visible_to_runtime"] is False
    raw = (trial_files / "cve.json").read_bytes()
    assert report["input"]["cve_record"] == json.loads(raw)
    assert report["input"]["cve_record_sha256"] == hashlib.sha256(raw).hexdigest()
    for request in requests:
        assert evaluator["model"] not in json.dumps(request)
        assert "NOT FOR MODELS" not in json.dumps(request)
        context = json.loads(request["messages"][1]["content"])
        assert context["cve_record"] == json.loads(raw)
    assert report["usage"]["model_calls"] == 10
    assert report["usage"]["tool_calls"] == 3
    assert len(report["completed_outputs"]) == 7
    tool_context = json.loads(requests[2]["messages"][-1]["content"])
    assert tool_context["untrusted_tool_result"]["lines"][1]["text"] == (
        "    return value == 'safe'"
    )
    review = report["review"]
    assert review["recommendation_hash"] == recommendation_hash(review["recommendation"])
    assert len(review["recommendation"]["options"]) == 3
    assert len(review["recommendation"]["decision"]["ranked_option_ids"]) == 3
    for request in requests[-2:]:
        assert len(request["messages"]) == 2  # Fresh critic and decider contexts.
        context = json.loads(request["messages"][1]["content"])
        unattributed = json.dumps(context["unattributed_contributions"])
        for node in report["config"]["nodes"]:
            assert node["id"] not in unattributed
            if "model" in node:
                assert node["model"] not in unattributed
        assert "NOT FOR MODELS" not in json.dumps(request)
        assert "requested_model" not in unattributed
    frozen = trial_files / "output" / "report.json"
    assert (
        hashlib.sha256(frozen.read_bytes()).hexdigest()
        == (trial_files / "output" / "report.sha256").read_text().strip()
    )
    assert KEY not in frozen.read_text(encoding="utf-8")
    trace = (trial_files / "output" / "trace.jsonl").read_text(encoding="utf-8")
    assert KEY not in trace
    assert "provider-request-1" in trace
    assert "transport-request-1" in trace
    assert "latency_seconds" in trace
    assert "requested_model" in trace and "returned_model" in trace
    with pytest.raises(FileExistsError):
        await run_trial(
            trial_files / "cve.json",
            trial_files / "repo",
            trial_files / "config.toml",
            trial_files / "output",
        )


async def test_mcp_tools_are_manifest_only_and_structured(trial_files):
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    async with Client(build_evidence_server(store)) as client:
        listed = await client.call_tool("code.list_files", {})
        assert listed.structured_content["data"]["files"][0]["path"] == "module.py"
        found = await client.call_tool("code.search", {"query": "return"})
        assert found.structured_content["data"]["matches"][0]["line"] == 2
        literal = await client.call_tool("code.search", {"query": ".*"})
        assert literal.structured_content["data"]["matches"] == []
        for path in (
            "../evaluator/held-out.txt",
            "../../evaluator/held-out.txt",
            "C:/outside.txt",
            "/etc/passwd",
            ".git/config",
            "unlisted.py",
            "a\\b.py",
        ):
            result = await client.call_tool("code.read_file", {"path": path})
            assert result.structured_content["error"] is not None
            assert "NOT FOR MODELS" not in json.dumps(result.structured_content)
        invalid = await client.call_tool(
            "code.read_file", {"path": "module.py", "start_line": 1, "end_line": 101}
        )
        assert invalid.structured_content == {"error": "invalid_tool_arguments", "data": None}


async def test_scoped_search_keeps_the_manifest_boundary(trial_files):
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    async with Client(build_evidence_server(store)) as client:
        found = await client.call_tool("code.search", {"query": "return", "path": "module.py"})
        assert found.structured_content["data"]["matches"][0]["path"] == "module.py"
        for path in ("../evaluator/held-out.txt", "unlisted.py", "C:/outside.py"):
            denied = await client.call_tool("code.search", {"query": "return", "path": path})
            assert denied.structured_content["error"] is not None
            assert denied.structured_content["data"] is None


async def test_search_can_be_scoped_to_a_directory(trial_files):
    (trial_files / "repo" / "pkg").mkdir()
    (trial_files / "repo" / "pkg" / "inner.py").write_text("return 2\n", encoding="utf-8")
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    async with Client(build_evidence_server(store)) as client:
        for path in ("pkg", "pkg/"):
            found = await client.call_tool("code.search", {"query": "return", "path": path})
            matches = found.structured_content["data"]["matches"]
            assert [match["path"] for match in matches] == ["pkg/inner.py"]
        missing = await client.call_tool("code.search", {"query": "return", "path": "pk"})
        assert missing.structured_content["error"] == "path_not_in_manifest"


async def test_read_range_error_can_be_corrected_without_relaxing_path_permissions(trial_files):
    actions = outputs()
    actions[0:0] = [
        {
            "kind": "tool_call",
            "call": {
                "tool": "code.read_file",
                "arguments": {"path": "module.py", "start_line": 20, "end_line": 21},
            },
        },
        {
            "kind": "tool_call",
            "call": {
                "tool": "code.read_file",
                "arguments": {"path": "module.py", "start_line": 1, "end_line": 2},
            },
        },
    ]
    report, requests = await run(trial_files, actions)
    assert report["status"] == "awaiting_human_review"
    assert report["usage"]["tool_calls"] == 2
    context = json.loads(requests[0]["messages"][1]["content"])
    assert context["repository"] == {
        "text_file_count": 1,
        "top_level_entries": [{"name": "module.py", "text_files": 1}],
    }
    error = json.loads(requests[1]["messages"][-1]["content"])
    assert error["untrusted_tool_result"] == {"error": "line_range_outside_file"}


async def test_remaining_tool_budget_requires_final_at_zero(trial_files):
    path = trial_files / "config.toml"
    text = "\n".join(
        "max_tool_turns_per_node = 1" if line.startswith("max_tool_turns_per_node =") else line
        for line in path.read_text().splitlines()
    )
    path.write_text(text)
    actions = outputs()
    actions.insert(0, {"kind": "tool_call", "call": {"tool": "code.list_files", "arguments": {}}})
    report, requests = await run(trial_files, actions)
    assert report["status"] == "awaiting_human_review"
    before = json.loads(requests[0]["messages"][0]["content"].splitlines()[-1])
    after = json.loads(requests[1]["messages"][0]["content"].splitlines()[-1])
    assert before["remaining_tool_calls_for_this_stage"] == 1
    assert before["allowed_tools"]
    assert after["remaining_tool_calls_for_this_stage"] == 0
    assert after["allowed_tools"] == []
    assert "return kind=final" in after["budget_instruction"]
    assert requests[0]["response_format"]["type"] == "json_schema"
    assert requests[0]["response_format"]["json_schema"]["strict"] is True
    final_format = requests[1]["response_format"]
    assert final_format["type"] == "json_schema"
    schema = final_format["json_schema"]["schema"]
    final_ref = schema["properties"]["response"]["$ref"].rsplit("/", 1)[-1]
    assert schema["$defs"][final_ref]["properties"]["kind"]["const"] == "final"
    assert "ToolRequest" not in schema["$defs"]
    assert "Return kind=final now" in requests[1]["messages"][-1]["content"]
    assert requests[1]["provider"]["require_parameters"] is True


@pytest.mark.parametrize("contract", list(OUTPUT_MODELS.values()))
def test_provider_schemas_are_closed_and_strict_compatible(contract):
    schema = strict_response_schema(ResponseEnvelope[ToolRequest | FinalResponse[contract]])
    assert schema["type"] == "object"
    assert "anyOf" not in schema

    def check(value):
        if isinstance(value, dict):
            assert "default" not in value
            assert "discriminator" not in value
            assert "oneOf" not in value
            if value.get("type") == "object":
                assert value["additionalProperties"] is False
                assert value["required"] == list(value.get("properties", {}))
            for child in value.values():
                check(child)
        elif isinstance(value, list):
            for child in value:
                check(child)

    check(schema)
    original = ResponseEnvelope[ToolRequest | FinalResponse[contract]].model_json_schema()
    assert "discriminator" in json.dumps(original)


async def test_payment_error_records_only_redacted_structured_diagnostics(trial_files):
    calls = 0

    def handle(request):
        nonlocal calls
        calls += 1
        return httpx.Response(
            402,
            json={
                "error": {
                    "code": 402,
                    "message": f"Request token allowance exceeded for {KEY}.",
                    "metadata": {"raw": "private provider metadata"},
                }
            },
        )

    report = await run_trial(
        trial_files / "cve.json",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
        transport=httpx.MockTransport(handle),
    )
    assert calls == 1
    assert report["failure"]["http_status"] == 402
    assert report["failure"]["provider_error_code"] == "402"
    assert "[REDACTED]" in report["failure"]["provider_error_message"]
    artifacts = "".join(
        path.read_text(encoding="utf-8") for path in (trial_files / "output").iterdir()
    )
    assert KEY not in artifacts
    assert "private provider metadata" not in artifacts


def test_strict_schema_encodes_evidence_and_objection_requirements():
    schema = strict_response_schema(ResponseEnvelope[FinalResponse[Proposal]])
    cited, gap = schema["$defs"]["Claim"]["anyOf"]
    assert cited["properties"]["citations"]["minItems"] == 1
    assert gap["properties"]["evidence_gaps"]["minItems"] == 1
    critique_schema = strict_response_schema(ResponseEnvelope[FinalResponse[Critique]])
    objection_claim = critique_schema["$defs"]["Objection"]["properties"]["claim"]
    assert objection_claim["properties"]["citations"]["minItems"] == 1


def test_text_only_decision_schema_forbids_invented_quotes():
    schema = strict_response_schema(
        ResponseEnvelope[FinalResponse[Decision]], citations_available=False
    )
    assert "Citation" not in schema["$defs"]
    claim = schema["$defs"]["Claim"]
    assert claim["properties"]["citations"]["maxItems"] == 0
    assert claim["properties"]["evidence_gaps"]["minItems"] == 1


@pytest.mark.parametrize("eventual_success", [True, False])
@pytest.mark.parametrize("status", [402, 429])
async def test_only_explicit_inflight_reservations_get_bounded_retries(
    trial_files, monkeypatch, eventual_success, status
):
    calls = 0
    delays = []
    actions = outputs()

    async def sleep(delay):
        delays.append(delay)

    monkeypatch.setattr(
        "capstone.modules.deliberation.services.source_workflow.asyncio.sleep", sleep
    )

    def handle(request):
        nonlocal calls
        calls += 1
        if not eventual_success or calls <= 2:
            return httpx.Response(
                status,
                json={
                    "error": {
                        "code": status,
                        "message": (
                            (
                                "This request would exceed your available credits given your "
                                "current in-flight requests. Retry after in-flight requests "
                                "settle, or add credits."
                            )
                            if status == 402
                            else "OpenRouter could not verify available credits for this request "
                            "in time. Retry shortly."
                        ),
                    }
                },
            )
        return provider(request, actions.pop(0))

    report = await run_trial(
        trial_files / "cve.json",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
        transport=httpx.MockTransport(handle),
    )
    if eventual_success:
        assert report["status"] == "awaiting_human_review"
        assert calls == 9
        assert delays == report["config"]["reservation_retry_delays_seconds"][:2]
    else:
        assert report["status"] == "failed"
        assert report["failure"]["http_status"] == status
        assert calls == 4
        assert delays == report["config"]["reservation_retry_delays_seconds"]
    assert report["usage"]["model_calls"] == calls


async def test_explicit_token_allowance_adjusts_once_and_reuses_the_smaller_cap(trial_files):
    requests = []
    actions = outputs()
    actions.insert(0, {"kind": "tool_call", "call": {"tool": "code.list_files", "arguments": {}}})

    def handle(request):
        body = json.loads(request.content)
        requests.append(body)
        if len(requests) == 1:
            return httpx.Response(
                402,
                json={
                    "error": {
                        "code": 402,
                        "message": ("You requested up to 700 tokens, but can only afford 500."),
                    }
                },
            )
        return provider(request, actions.pop(0))

    report = await run_trial(
        trial_files / "cve.json",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
        transport=httpx.MockTransport(handle),
    )
    assert report["status"] == "awaiting_human_review"
    assert [body["max_tokens"] for body in requests[:3]] == [700, 450, 450]
    assert requests[3]["max_tokens"] == 6000
    assert report["usage"]["model_calls"] == 9


async def test_token_allowance_below_stage_minimum_is_not_retried(trial_files):
    calls = 0

    def handle(request):
        nonlocal calls
        calls += 1
        return httpx.Response(
            402,
            json={
                "error": {
                    "code": 402,
                    "message": "You requested up to 700 tokens, but can only afford 200.",
                }
            },
        )

    report = await run_trial(
        trial_files / "cve.json",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
        transport=httpx.MockTransport(handle),
    )
    assert report["status"] == "failed"
    assert report["failure"]["http_status"] == 402
    assert calls == 1


async def test_context_selection_preserves_full_report(trial_files):
    path = trial_files / "config.toml"
    text = path.read_text()
    text = text.replace(
        'id = "assess-compatibility"',
        'id = "assess-compatibility"\ncontext_contracts = ["proposal"]',
    )
    text = text.replace(
        'id = "rank-options"',
        'id = "rank-options"\nsummarize_reviews = true\nproposal_overview = true',
    )
    path.write_text(text)
    report, requests = await run(trial_files, outputs())
    assert report["status"] == "awaiting_human_review"
    assert report["usage"]["tool_calls"] == 0
    assert "initial_evidence" not in report
    selected = json.loads(requests[3]["messages"][1]["content"])
    assert set(selected) == {"cve_record", "repository", "unattributed_contributions"}
    assert [entry["contract"] for entry in selected["unattributed_contributions"]] == ["proposal"]
    final = json.loads(requests[-1]["messages"][1]["content"])
    for entry in final["unattributed_contributions"]:
        if entry["contract"] == "analysis":
            assert set(entry["output"]) == {"conclusion"}
        elif entry["contract"] == "proposal":
            assert set(entry["output"]["options"][0]) == {"id", "name", "change", "residual_risks"}
    assert "security_benefit" in report["completed_outputs"][1]["output"]["options"][0]


async def test_failed_prefix_resume_reuses_only_validated_outputs(trial_files):
    actions = [outputs()[0], {"invalid": True}, {"invalid": True}]
    first, _ = await run(trial_files, actions, output="first")
    assert first["status"] == "failed"
    previous = trial_files / "first" / "report.json"
    original = previous.read_bytes()
    report, requests = await run(
        trial_files, outputs()[1:], output="resumed", resume_report=previous
    )
    assert report["status"] == "awaiting_human_review"
    assert len(requests) == 6
    assert report["resume"]["restored_nodes"] == ["plan-work"]
    assert report["completed_outputs"][0]["restored"] is True
    assert previous.read_bytes() == original
    for request in requests:
        context = json.loads(request["messages"][1]["content"])
        assert "restored" not in json.dumps(context["unattributed_contributions"])


async def test_decider_can_trigger_a_real_revision_round(trial_files):
    first = outputs()
    first[-1]["output"]["request_revision"] = True
    first[-1]["output"]["revision_instructions"] = ["Address the supported guard objection."]
    actions = first + outputs(False)[1:]
    report, requests = await run(trial_files, actions)
    assert report["status"] == "awaiting_human_review"
    assert report["round_count"] == 1
    assert len(requests) == 13
    assert len(report["active_completed_outputs"]) == 7
    assert len(report["completed_outputs"]) == 13
    revised = json.loads(requests[7]["messages"][1]["content"])
    assert revised["revision_context"][-1]["output"]["request_revision"] is True
    critic = json.loads(requests[11]["messages"][1]["content"])
    assert "revision_context" not in critic
    assert len(requests[11]["messages"]) == 2
    assert report["review"]["unresolved_revision_request"] is False


async def test_node_system_prompt_override_is_explicit_and_versioned(trial_files):
    path = trial_files / "config.toml"
    text = path.read_text().replace(
        'id = "rank-options"',
        'id = "rank-options"\nsystem_prompt = "trial-prompts/compact-decision-system.txt"',
    )
    path.write_text(text)
    report, requests = await run(trial_files, outputs())
    assert report["status"] == "awaiting_human_review"
    expected = (
        (trial_files / "trial-prompts" / "compact-decision-system.txt")
        .read_bytes()
        .decode("utf-8")
        .strip()
    )
    assert expected in requests[-1]["messages"][0]["content"]
    assert (
        "Every role receives the supplied public CVE"
        not in (requests[-1]["messages"][0]["content"])
    )
    assert "__system__:rank-options" in report["prompt_sha256"]


async def test_revision_limit_routes_unresolved_work_to_human_review(trial_files):
    first = outputs()
    first[-1]["output"]["request_revision"] = True
    first[-1]["output"]["revision_instructions"] = ["Resolve the supported guard objection."]
    actions = copy.deepcopy(first)
    for _ in range(2):
        actions.extend(copy.deepcopy(first[1:]))
    report, requests = await run(trial_files, actions)
    assert report["status"] == "awaiting_human_review"
    assert report["round_count"] == 2
    assert len(requests) == 19
    assert report["review"]["revision_limit_reached"] is True
    assert report["review"]["unresolved_revision_request"] is True
    assert report["security_proven"] is False


@pytest.mark.parametrize("bad_quote", [False, True])
async def test_rpc_resume_keeps_evidence_and_correction_state(trial_files, bad_quote):
    actions = [outputs()[0]]
    if bad_quote:
        invalid = outputs()[1]
        invalid["output"]["options"][0]["change"]["citations"][0]["quote"] = "not in source"
        actions.append(invalid)
    else:
        actions.append(
            {
                "kind": "tool_call",
                "call": {"tool": "code.read_file", "arguments": {"path": "module.py"}},
            }
        )
    calls = 0

    def handle(request):
        nonlocal calls
        calls += 1
        if calls == 3:
            return httpx.Response(503, json={"error": {"message": "Temporary outage."}})
        return provider(request, actions.pop(0))

    first = await run_trial(
        trial_files / "cve.json",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "first",
        transport=httpx.MockTransport(handle),
    )
    assert first["pending_node"]["corrections"] == int(bad_quote)
    report, requests = await run(
        trial_files,
        outputs()[1:],
        output="continued",
        resume_report=trial_files / "first" / "report.json",
    )
    assert report["status"] == "awaiting_human_review"
    assert len(requests) == 6
    assert report["pending_node"] is None
    assert report["resume"]["pending_node"] == "generate-options"
    if bad_quote:
        assert "citation_issues" in requests[0]["messages"][-1]["content"]
        assert "def check(value):" in requests[0]["messages"][-1]["content"]
    else:
        assert "untrusted_tool_result" in requests[0]["messages"][-1]["content"]


def test_citation_layout_normalization_restores_only_actual_source_bytes(trial_files):
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    candidate = Proposal.model_validate(proposal())
    citation = candidate.options[0].change.citations[0]
    citation.start_line = 1
    citation.end_line = 2
    citation.quote = "def check(value):\nreturn value == 'safe'"
    with pytest.raises(EvidenceError, match="citation_quote_not_found"):
        validate_output(candidate, [], store)
    changes = []
    validate_output(candidate, [], store, normalize_layout=True, normalizations=changes)
    assert citation.quote == SOURCE.rstrip("\n")
    assert len(changes) == 1
    assert changes[0]["original_quote"] != changes[0]["canonical_source_quote"]


@pytest.mark.parametrize(
    "quote",
    ["def check(value):\n...", "def check(value):\nreturn value == 'unsafe'"],
)
def test_citation_layout_never_invents_or_changes_code(trial_files, quote):
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    candidate = Proposal.model_validate(proposal())
    citation = candidate.options[0].change.citations[0]
    citation.start_line = 1
    citation.end_line = 2
    citation.quote = quote
    with pytest.raises(EvidenceError, match="citation_quote_not_found"):
        validate_output(candidate, [], store, normalize_layout=True)


@pytest.mark.parametrize("change", ["hash", "case", "source", "model", "prompt"])
async def test_resume_rejects_mismatched_provenance_before_model_calls(trial_files, change):
    await run(trial_files, [outputs()[0], {"invalid": True}, {"invalid": True}], output="first")
    previous = trial_files / "first" / "report.json"
    report = json.loads(previous.read_bytes())
    if change in {"hash", "case"}:
        report["input"]["cve_record_sha256"] = "0" * 64
    elif change == "source":
        report["input"]["repository"]["manifest_sha256"] = "0" * 64
    elif change == "model":
        report["completed_outputs"][0]["requested_model"] = "openai/gpt-4o-mini"
    else:
        report["prompt_sha256"]["__system__"] = "0" * 64
    previous.write_text(json.dumps(report), encoding="utf-8")
    if change != "hash":
        previous.with_suffix(".sha256").write_text(
            hashlib.sha256(previous.read_bytes()).hexdigest(), encoding="ascii"
        )
    result, requests = await run(trial_files, [], output="rejected", resume_report=previous)
    assert result["status"] == "failed"
    assert result["failure"]["code"].startswith("resume_")
    assert requests == []


@pytest.mark.parametrize(
    "path",
    [
        "../module.py",
        "./module.py",
        "a/../module.py",
        "a//b.py",
        ".git/config",
        "dir/.hidden",
        "C:/module.py",
        "module.py:stream",
        "/module.py",
        "a\\b.py",
        "CON",
        "a/NUL.txt",
        "a/COM1",
        "module.py.",
        "module.py ",
    ],
)
def test_invalid_manifest_paths(path):
    with pytest.raises(EvidenceError):
        relative_path(path)


@pytest.mark.parametrize(
    "change", ["cve_not_json", "cve_without_id", "cve_size", "empty_repo", "file_limit"]
)
async def test_input_validation_stops_before_http(trial_files, change):
    if change == "cve_not_json":
        (trial_files / "cve.json").write_text("not json", encoding="utf-8")
    elif change == "cve_without_id":
        record = cve_record()
        del record["cveMetadata"]["cveId"]
        (trial_files / "cve.json").write_text(json.dumps(record), encoding="utf-8")
    elif change == "cve_size":
        (trial_files / "cve.json").write_text(" " * 1048577, encoding="utf-8")
    elif change == "empty_repo":
        (trial_files / "repo" / "module.py").unlink()
    else:
        (trial_files / "repo" / "second.py").write_text("x = 1\n", encoding="utf-8")
        path = trial_files / "config.toml"
        path.write_text(path.read_text().replace("max_files = 20000", "max_files = 1"))
    report, calls = await run(trial_files, [])
    assert report["status"] == "failed"
    assert calls == []
    assert report["completed_outputs"] == []
    assert report["assessment_scope"]["full_instructor_compliance_claimed"] is False
    assert report["assessment_scope"]["checkpoint_backend"] == "InMemorySaver"


def test_repository_scan_is_generic_and_skips_unsafe_entries(trial_files):
    repo = trial_files / "repo"
    (repo / ".git").mkdir()
    (repo / ".git" / "config").write_text("[remote]", encoding="utf-8")
    (repo / ".env").write_text("SECRET=1", encoding="utf-8")
    (repo / "node_modules" / "lib").mkdir(parents=True)
    (repo / "node_modules" / "lib" / "index.js").write_text("x", encoding="utf-8")
    (repo / "image.png").write_bytes(b"\x89PNG\x00\x01")
    (repo / "big.txt").write_text("x" * 2048, encoding="utf-8")
    (repo / "src" / "deep").mkdir(parents=True)
    (repo / "src" / "deep" / "view.html").write_text("<p>{{ v }}</p>\n", encoding="utf-8")
    from capstone.modules.deliberation.models.source import RepositoryLimits

    store = EvidenceStore(
        trial_files / "cve.json",
        repo,
        RepositoryLimits(max_file_bytes=1024, exclude_dirs=["node_modules"]),
    )
    assert [entry.path for entry in store.manifest.files] == ["module.py", "src/deep/view.html"]
    assert store.skipped == {
        "hidden": 2,
        "excluded_directory": 1,
        "non_text": 1,
        "oversized": 1,
    }
    listing = store.list_files()
    assert listing.total == 2 and listing.next_offset is None
    assert listing.files[1].line_count == 1
    nested = store.list_files(ListArguments(directory="src"))
    assert [item.path for item in nested.files] == ["src/deep/view.html"]
    with pytest.raises(EvidenceError):
        store.list_files(ListArguments(directory="../evaluator"))


def test_repository_listing_is_paginated(trial_files):
    for index in range(250):
        (trial_files / "repo" / f"file{index:03}.txt").write_text("line\n", encoding="utf-8")
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    first = store.list_files()
    assert len(first.files) == 200 and first.total == 251 and first.next_offset == 200
    second = store.list_files(ListArguments(offset=200))
    assert len(second.files) == 51 and second.next_offset is None


def test_raw_cve_record_is_preserved_byte_for_byte(trial_files):
    raw = b'{"cveMetadata": {"cveId": "CVE-2099-12345"}, "unknownField": [1, 2.50, null]}'
    (trial_files / "cve.json").write_bytes(raw)
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    assert store.cve_record == json.loads(raw)
    assert store.cve_record_sha256 == hashlib.sha256(raw).hexdigest()
    assert store.cve_id == "CVE-2099-12345"


def test_source_symlink_skipped_and_link_root_rejected(trial_files):
    link = trial_files / "repo" / "linked.py"
    try:
        link.symlink_to(trial_files / "evaluator" / "held-out.txt")
    except OSError:
        pytest.skip("This Windows account cannot create symbolic links.")
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    assert "linked.py" not in store.texts and store.skipped["link"] == 1
    root_link = trial_files / "repo-link"
    root_link.symlink_to(trial_files / "repo", target_is_directory=True)
    with pytest.raises(EvidenceError, match="links_not_allowed"):
        EvidenceStore(trial_files / "cve.json", root_link)


@pytest.mark.parametrize("attribute", [2, 1024])
def test_hidden_or_reparse_source_skipped_without_link_privileges(
    trial_files, monkeypatch, attribute
):
    from capstone.modules.tools.controllers import source_evidence

    (trial_files / "repo" / "other.py").write_text("y = 2\n", encoding="utf-8")
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        info = real_lstat(path, *args, **kwargs)
        if os.path.basename(path) != "module.py":
            return info
        return SimpleNamespace(
            st_mode=info.st_mode,
            st_size=info.st_size,
            st_dev=info.st_dev,
            st_ino=info.st_ino,
            st_file_attributes=attribute,
        )

    monkeypatch.setattr(source_evidence.os, "lstat", lstat)
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    assert "module.py" not in store.texts and "other.py" in store.texts


def test_verified_corpus_is_frozen_in_memory(trial_files):
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    (trial_files / "repo" / "module.py").write_text("changed")
    assert store.texts["module.py"] == SOURCE


def test_tool_response_and_query_bounds(trial_files):
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    result = store.search(SearchArguments(query="value", limit=1))
    assert result.truncated and len(result.matches) == 1
    store.lines["module.py"] = ["x" * 40001]
    with pytest.raises(EvidenceError, match="tool_response_too_large"):
        store.read_file(ReadArguments(path="module.py", end_line=1))
    for query in ("", " ", "line\nbreak", "x" * 201):
        with pytest.raises(ValidationError):
            SearchArguments(query=query)


@pytest.mark.parametrize(
    "mutation", ["quote", "range", "path", "ranking", "selection", "objections"]
)
def test_programmatic_output_checks(trial_files, mutation):
    store = EvidenceStore(trial_files / "cve.json", trial_files / "repo")
    previous = [Proposal.model_validate(proposal()), Critique.model_validate(critique())]
    value = decision()
    if mutation == "quote":
        value["rationale"]["citations"][0]["quote"] = "not in source"
    elif mutation == "range":
        value["rationale"]["citations"][0]["end_line"] = 999
    elif mutation == "path":
        value["rationale"]["citations"][0]["path"] = "../evaluator/held-out.txt"
    elif mutation == "ranking":
        value["ranked_option_ids"] = ["strict-guard"] * 3
    elif mutation == "selection":
        value["selected_option_id"] = "disable-entry"
    else:
        value["objection_dispositions"] = []
    with pytest.raises(EvidenceError):
        validate_output(Decision.model_validate(value), previous, store)


def test_critique_cannot_force_or_invent_unsupported_objection():
    value = critique()
    value["no_substantiated_flaw"] = True
    with pytest.raises(ValidationError):
        Critique.model_validate(value)
    value = critique()
    value["objections"][0]["claim"] = claim(gap=True)
    with pytest.raises(ValidationError):
        Critique.model_validate(value)


async def test_schema_correction_is_bounded_and_partial_results_survive(trial_files):
    actions = outputs()
    actions[1:2] = [{"kind": "final", "output": {}}, {"kind": "final", "output": {}}]
    report, requests = await run(trial_files, actions)
    assert report["status"] == "failed"
    assert report["failure"]["code"] == "output_validation_failed"
    assert len(requests) == 3
    assert len(report["completed_outputs"]) == 1
    assert "Correct it once" in requests[-1]["messages"][-1]["content"]


async def test_one_schema_correction_can_succeed(trial_files):
    actions = outputs()
    actions.insert(0, {"bad": "schema"})
    report, requests = await run(trial_files, actions)
    assert report["status"] == "awaiting_human_review"
    assert len(requests) == 8


@pytest.mark.parametrize(
    "error", ["http", "timeout", "transport", "response", "model", "truncated"]
)
async def test_provider_failures_are_safe_and_not_retried(trial_files, error):
    count = 0

    def handle(request):
        nonlocal count
        count += 1
        if error == "http":
            return httpx.Response(402, text=f"private provider error {KEY}")
        if error == "timeout":
            raise httpx.ReadTimeout(f"private timeout {KEY}", request=request)
        if error == "transport":
            raise httpx.ConnectError(f"private connection {KEY}", request=request)
        if error == "response":
            return httpx.Response(200, text=f"not valid JSON {KEY}")
        return provider(
            request,
            outputs()[0],
            model="wrong/model" if error == "model" else None,
            finish="length" if error == "truncated" else "stop",
        )

    report = await run_trial(
        trial_files / "cve.json",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
        transport=httpx.MockTransport(handle),
    )
    assert report["status"] == "failed"
    assert count == 1
    artifacts = "".join(
        path.read_text(encoding="utf-8") for path in (trial_files / "output").iterdir()
    )
    assert KEY not in artifacts
    assert "private provider error" not in artifacts
    assert "private timeout" not in artifacts


@pytest.mark.parametrize(
    "budget",
    [
        "max_model_calls = 1",
        "max_tool_calls = 0",
        "max_tool_turns_per_node = 0",
        "max_total_output_tokens = 100",
        "max_usd = 0.000001",
    ],
)
async def test_budgets_are_enforced_before_side_effects(trial_files, budget):
    path = trial_files / "config.toml"
    text = path.read_text()
    name = budget.split(" = ")[0]
    text = "\n".join(budget if line.startswith(name + " =") else line for line in text.splitlines())
    path.write_text(text)
    actions = outputs()
    if name in {"max_tool_calls", "max_tool_turns_per_node"}:
        actions.insert(
            0, {"kind": "tool_call", "call": {"tool": "code.list_files", "arguments": {}}}
        )
    report, requests = await run(trial_files, actions)
    assert report["status"] == "failed"
    assert "budget_exhausted" in report["failure"]["code"]
    assert report["usage"]["tool_calls"] == 0
    assert len(requests) <= 1


async def test_allowed_tool_is_checked_in_code(trial_files):
    path = trial_files / "config.toml"
    text = path.read_text()
    text = text.replace('contract = "plan"', 'contract = "plan"\nallowed_tools = []')
    path.write_text(text)
    actions = [{"kind": "tool_call", "call": {"tool": "code.list_files", "arguments": {}}}]
    report, _ = await run(trial_files, actions)
    assert report["failure"]["code"] == "tool_not_allowed"
    assert report["usage"]["tool_calls"] == 0


async def test_rejected_tool_path_stops_instead_of_success_fallback(trial_files):
    action = {
        "kind": "tool_call",
        "call": {"tool": "code.read_file", "arguments": {"path": "../evaluator/held-out.txt"}},
    }
    report, requests = await run(trial_files, [action])
    assert report["failure"]["code"] == "evidence_tool_failed"
    assert len(requests) == 1
    assert report["completed_outputs"] == []


async def test_arbitrary_tool_cannot_run(trial_files):
    forbidden = {"kind": "tool_call", "call": {"tool": "shell", "arguments": {}}}
    report, _ = await run(trial_files, [forbidden, forbidden])
    assert report["failure"]["code"] == "output_validation_failed"
    assert report["usage"]["tool_calls"] == 0


async def test_model_echoed_key_is_redacted_before_hashing_and_persistence(trial_files):
    actions = outputs()
    actions[-1]["output"]["rationale"]["text"] = f"Model echoed {KEY}"
    report, _ = await run(trial_files, actions)
    assert report["status"] == "awaiting_human_review"
    assert KEY not in json.dumps(report)
    assert "[REDACTED]" in json.dumps(report)
    assert report["review"]["recommendation_hash"] == recommendation_hash(
        report["review"]["recommendation"]
    )
    assert KEY not in (trial_files / "output" / "trace.jsonl").read_text()


async def test_missing_key_is_honest(trial_files, monkeypatch):
    monkeypatch.delenv("CAPSTONE_MODEL_KEY")
    report, requests = await run(trial_files, [])
    assert report["failure"]["code"] == "missing_model_key"
    assert requests == []


async def test_output_must_not_pollute_input(trial_files):
    with pytest.raises(TrialFailure, match="output_must_be_outside_input"):
        await run_trial(
            trial_files / "cve.json",
            trial_files / "repo",
            trial_files / "config.toml",
            trial_files / "repo" / "output",
        )
    assert not (trial_files / "repo" / "output").exists()


def test_contracts_and_configuration_are_not_tied_to_agent_names():
    config, _ = load_config(ROOT / "configs" / "trial.toml")
    value = config.model_dump()
    renamed = {}
    for index, node in enumerate(value["nodes"]):
        renamed[node["id"]] = f"custom-node-{index}"
        node["id"] = f"custom-node-{index}"
    value["graph"]["start"] = renamed[value["graph"]["start"]]
    for node in value["graph"]["nodes"]:
        node["name"] = renamed.get(node["name"], node["name"])
        node["next"] = renamed.get(node["next"], node["next"])
        node["routes"] = {
            route: renamed.get(target, target) for route, target in node["routes"].items()
        }
    assert TrialConfig.model_validate(value).nodes[0].id == "custom-node-0"
    bad = copy.deepcopy(value)
    bad["nodes"][0]["contract"] = "decision"
    with pytest.raises(ValidationError):
        TrialConfig.model_validate(bad)


@pytest.mark.parametrize("change", ["same_family", "gold_access", "runtime_execution", "gold_path"])
def test_external_evaluator_is_declaration_only_with_no_gold_access(change):
    config, _ = load_config(ROOT / "configs" / "trial.toml")
    value = config.model_dump()
    if change == "same_family":
        value["evaluator"]["model"] = "openai/gpt-4.1"
    elif change == "gold_access":
        value["evaluator"]["gold_visible_to_runtime"] = True
    elif change == "runtime_execution":
        value["evaluator"]["execution"] = "during_runtime"
    else:
        value["evaluator"]["rubric_path"] = "../evaluator/expected-rubric.json"
    with pytest.raises(ValidationError):
        TrialConfig.model_validate(value)


def test_prompts_and_configs_contain_no_case_or_count_specific_text():
    for path in [
        *(ROOT / "configs" / "trial-prompts").glob("*.txt"),
        *(ROOT / "configs").glob("trial*.toml"),
    ]:
        text = path.read_text(encoding="utf-8").casefold()
        for forbidden in (
            "fossbilling",
            "twig",
            "admin/",
            "initial_reads",
            "constraints",
            "three",
            "five",
        ):
            assert forbidden not in text, (path.name, forbidden)


@pytest.mark.parametrize("compact", [False, True])
async def test_any_cve_and_any_repository_run_without_modification(trial_files, compact):
    """Swap both inputs; the same config, prompts, and code run unchanged."""
    if compact:
        shutil.copyfile(ROOT / "configs" / "trial-compact.toml", trial_files / "config.toml")
    other_repo = trial_files / "other-repo"
    (other_repo / "web" / "views").mkdir(parents=True)
    (other_repo / "web" / "views" / "page.js").write_text(
        "function render(el, html) {\n  el.innerHTML = html;\n}\n", encoding="utf-8"
    )
    (other_repo / "README.md").write_text("# Other project\n", encoding="utf-8")
    other_cve = trial_files / "other-cve.json"
    record = cve_record("CVE-2098-0001", "Cross-site scripting in page rendering.")
    record["containers"]["adp"] = [{"metrics": [{"other": {"type": "ssvc"}}]}]
    other_cve.write_text(json.dumps(record), encoding="utf-8")
    citation = {
        "path": "web/views/page.js",
        "start_line": 2,
        "end_line": 2,
        "quote": "el.innerHTML = html;",
    }
    actions = json.loads(json.dumps(outputs()).replace('"module.py"', '"web/views/page.js"'))
    actions = json.loads(
        json.dumps(actions).replace(
            json.dumps(
                {
                    "path": "web/views/page.js",
                    "start_line": 1,
                    "end_line": 2,
                    "quote": "return value",
                }
            ),
            json.dumps(citation),
        )
    )
    requests = []

    def handle(request):
        requests.append(json.loads(request.content))
        return provider(request, actions.pop(0))

    report = await run_trial(
        other_cve,
        other_repo,
        trial_files / "config.toml",
        trial_files / "swapped",
        transport=httpx.MockTransport(handle),
    )
    assert report["status"] == "awaiting_human_review", report.get("failure")
    assert report["input"]["cve_id"] == "CVE-2098-0001"
    assert report["input"]["cve_record"] == record
    assert report["input"]["repository"]["text_file_count"] == 2
    context = json.loads(requests[0]["messages"][1]["content"])
    assert context["cve_record"] == record
    assert "module.py" not in json.dumps(requests)
    manifest = json.loads((trial_files / "swapped" / "manifest.json").read_text())
    assert [entry["path"] for entry in manifest["files"]] == ["README.md", "web/views/page.js"]


async def test_cve_id_is_fetched_from_the_official_api_unchanged(trial_files):
    raw = (trial_files / "cve.json").read_bytes()
    actions = outputs()
    seen = []

    def handle(request):
        seen.append(str(request.url))
        if request.url.host == "cveawg.mitre.org":
            return httpx.Response(200, content=raw)
        return provider(request, actions.pop(0))

    report = await run_trial(
        "CVE-2099-12345",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
        transport=httpx.MockTransport(handle),
    )
    assert report["status"] == "awaiting_human_review"
    assert seen[0] == "https://cveawg.mitre.org/api/cve/CVE-2099-12345"
    assert (trial_files / "output" / "cve-record.json").read_bytes() == raw
    assert report["input"]["cve_record_sha256"] == hashlib.sha256(raw).hexdigest()


async def test_cve_fetch_failure_is_reported_without_model_calls(trial_files):
    calls = []

    def handle(request):
        calls.append(str(request.url))
        return httpx.Response(404, json={"error": "not found"})

    report = await run_trial(
        "CVE-2099-99999",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
        transport=httpx.MockTransport(handle),
    )
    assert report["status"] == "failed"
    assert report["failure"]["code"] == "cve_fetch_failed"
    assert calls == ["https://cveawg.mitre.org/api/cve/CVE-2099-99999"]


def test_cli_trial_does_not_read_dotenv(trial_files, monkeypatch, capsys):
    async def fake_run(
        cve,
        repository,
        config_path,
        output_dir,
        *,
        resume_report=None,
        restart_pending_node=False,
    ):
        assert cve == "CVE-2099-12345"
        assert repository == trial_files / "repo"
        assert config_path == trial_files / "config.toml"
        assert resume_report is None
        assert restart_pending_node is False
        return {"status": "awaiting_human_review", "evaluation_success": False}

    def forbidden(*args, **kwargs):
        pytest.fail("The isolated trial must not read .env.")

    monkeypatch.setattr(cli, "load_dotenv", forbidden)
    monkeypatch.setattr("capstone.modules.evaluation.services.trial.run_trial", fake_run)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "capstone",
            "trial",
            "--cve",
            "cve-2099-12345",
            "--repo",
            str(trial_files / "repo"),
            "--trial-config",
            str(trial_files / "config.toml"),
            "--output",
            str(trial_files / "output"),
        ],
    )
    cli.main()
    assert json.loads(capsys.readouterr().out)["status"] == "awaiting_human_review"


async def test_single_main_engine_call_returns_typed_recommendation(trial_files):
    from capstone.core.runtime import run_case
    from capstone.modules.deliberation.models.source import CaseResult

    actions = outputs()
    requests = []

    def handle(request):
        requests.append(json.loads(request.content))
        return provider(request, actions.pop(0))

    result = await run_case(
        trial_files / "cve.json",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
        transport=httpx.MockTransport(handle),
    )
    assert isinstance(result, CaseResult)
    assert result.status == "awaiting_human_review"
    assert len(result.options) == 3
    assert result.decision.selected_option_id == "strict-guard"
    assert len(result.analyses) == 3
    assert isinstance(result.critique, Critique)
    assert result.failure is None
    assert result.security_proven is False
    assert result.recommendation_hash == recommendation_hash(
        result.recommendation.model_dump(mode="json")
    )
    assert len(requests) == 7
    assert not actions


async def test_evaluation_delegates_to_engine_exactly_once(trial_files, monkeypatch):
    calls = []
    report = {"status": "awaiting_human_review", "security_proven": False}

    async def engine(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(report=report)

    monkeypatch.setattr("capstone.core.runtime.run_case", engine)
    result = await run_trial(
        trial_files / "cve.json",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
    )
    assert result == report
    assert len(calls) == 1
    assert calls[0][0] == (
        trial_files / "cve.json",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
    )


async def test_configuration_edges_control_execution_order(trial_files):
    path = trial_files / "config.toml"
    text = path.read_text(encoding="utf-8")
    for name, old, new in (
        ("generate-options", "assess-security", "assess-operations"),
        ("assess-compatibility", "assess-operations", "challenge-evidence"),
        ("assess-operations", "challenge-evidence", "assess-security"),
    ):
        prefix = f'name = "{name}"\nkind = "model"\nnext = '
        text = text.replace(prefix + f'"{old}"', prefix + f'"{new}"')
    path.write_text(text, encoding="utf-8")
    report, _ = await run(trial_files, outputs())
    assert report["status"] == "awaiting_human_review"
    assert [entry["node"] for entry in report["completed_outputs"]] == [
        "plan-work",
        "generate-options",
        "assess-operations",
        "assess-security",
        "assess-compatibility",
        "challenge-evidence",
        "rank-options",
    ]


def test_stage_declaration_order_does_not_define_graph_order():
    config, _ = load_config(ROOT / "configs" / "trial.toml")
    value = config.model_dump()
    value["nodes"].reverse()
    value["graph"]["nodes"].reverse()
    restored = TrialConfig.model_validate(value)
    assert [node.id for node in restored.execution_nodes] == [
        node.id for node in config.execution_nodes
    ]


@pytest.mark.parametrize(
    "change",
    [
        "missing-target",
        "skip-critic",
        "unbounded-cycle",
        "revise-plan",
        "skip-human",
        "unconditional-decision",
        "unreachable-stage",
        "stage-kind",
        "too-many-revisions",
    ],
)
def test_source_profile_rejects_unsafe_graph_configurations(change):
    config, _ = load_config(ROOT / "configs" / "trial.toml")
    value = config.model_dump()
    nodes = {node["name"]: node for node in value["graph"]["nodes"]}
    if change == "missing-target":
        nodes["generate-options"]["next"] = "missing"
    elif change == "skip-critic":
        nodes["assess-operations"]["next"] = "rank-options"
    elif change == "unbounded-cycle":
        nodes["assess-operations"]["next"] = "generate-options"
    elif change == "revise-plan":
        nodes["revise-options"]["next"] = "plan-work"
    elif change == "skip-human":
        nodes["rank-options"]["routes"]["review"] = "__end__"
    elif change == "unconditional-decision":
        nodes["rank-options"]["routes"] = {}
        nodes["rank-options"]["next"] = "human-review"
    elif change == "unreachable-stage":
        value["graph"]["nodes"].append({"name": "unreachable", "kind": "model", "next": "__end__"})
    elif change == "stage-kind":
        nodes["human-review"]["kind"] = "model"
    else:
        value["max_revision_rounds"] = 3
    with pytest.raises(ValidationError):
        TrialConfig.model_validate(value)


async def test_main_engine_returns_explicit_failure_without_invented_output(
    trial_files, monkeypatch
):
    from capstone.core.runtime import run_case

    monkeypatch.delenv("CAPSTONE_MODEL_KEY")
    result = await run_case(
        trial_files / "cve.json",
        trial_files / "repo",
        trial_files / "config.toml",
        trial_files / "output",
    )
    assert result.status == "failed"
    assert result.failure == {"code": "missing_model_key"}
    assert result.options is None
    assert result.decision is None
    assert result.recommendation_hash is None


@pytest.mark.parametrize("adding", [False, True])
async def test_specialists_can_be_added_or_removed_in_configuration(
    trial_files, monkeypatch, adding
):
    config, prompts = load_config(trial_files / "config.toml")
    value = config.model_dump()
    graph = {node["name"]: node for node in value["graph"]["nodes"]}
    actions = outputs()
    if adding:
        added = copy.deepcopy(value["nodes"][4])
        added["id"] = "check-recovery"
        added["task"] = "Assess recovery requirements."
        value["nodes"].insert(5, added)
        graph["assess-operations"]["next"] = added["id"]
        value["graph"]["nodes"].append(
            {"name": added["id"], "kind": "model", "next": "challenge-evidence"}
        )
        prompts[added["id"]] = prompts["assess-operations"]
        actions.insert(5, copy.deepcopy(actions[4]))
    else:
        value["nodes"] = [node for node in value["nodes"] if node["id"] != "assess-compatibility"]
        value["graph"]["nodes"] = [
            node for node in value["graph"]["nodes"] if node["name"] != "assess-compatibility"
        ]
        graph["assess-security"]["next"] = "assess-operations"
        actions.pop(3)
    configured = TrialConfig.model_validate(value)
    monkeypatch.setattr(
        "capstone.modules.deliberation.services.source_workflow.load_config",
        lambda path: (configured, prompts),
    )
    report, requests = await run(trial_files, actions)
    assert report["status"] == "awaiting_human_review"
    assert len(requests) == (8 if adding else 6)
    assert sum(entry["contract"] == "analysis" for entry in report["completed_outputs"]) == (
        4 if adding else 2
    )


@pytest.mark.parametrize("output_format", ["json", "mermaid"])
def test_source_graph_command_exports_real_config_without_environment(
    trial_files, monkeypatch, capsys, output_format
):
    def forbidden(*args, **kwargs):
        pytest.fail("Graph export must not load credentials.")

    monkeypatch.setattr(cli, "load_dotenv", forbidden)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "capstone",
            "graph",
            "--source-config",
            str(trial_files / "config.toml"),
            "--format",
            output_format,
        ],
    )
    cli.main()
    rendered = capsys.readouterr().out
    if output_format == "json":
        graph = json.loads(rendered)
        assert graph["start"] == "plan-work"
        decider = next(node for node in graph["nodes"] if node["name"] == "rank-options")
        assert decider["routes"] == {"revise": "revise-options", "review": "human-review"}
    else:
        assert "rank-options -->|revise| revise-options" in rendered
        assert "revise-options --> generate-options" in rendered


def test_stored_historical_case_record_has_no_fix_details():
    path = ROOT / "cases" / "CVE-2026-111048" / "cve-record.json"
    record, _ = load_cve_record(path, 1048576)
    assert record["cveMetadata"]["cveId"] == "CVE-2026-111048"
    for container in [record["containers"]["cna"], *record["containers"].get("adp", [])]:
        assert "references" not in container
    text = path.read_text("utf-8")
    for leaked in ("0.8.9", "/commit/", "/pull/", "/releases/", "fixed in", "patched"):
        assert leaked not in text
