import json
from decimal import Decimal
from pathlib import Path

import httpx
import pytest

from capstone.cli import smoke
from capstone.core.config import load_settings
from capstone.core.runtime import create_runtime
from capstone.core.security import DomainError
from capstone.modules.cve_intelligence.fixtures import seed_example
from capstone.modules.deliberation.models.decision import (
    AgentResult,
    AgentTurn,
    Claim,
    ReviewRequest,
)
from capstone.modules.deliberation.services.cases import CaseService
from capstone.modules.deliberation.services.providers import ChatBudget, OpenAIProvider


async def test_legacy_smoke_cannot_call_chat_with_a_key(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.setenv("OPENROUTER_CHAT_ENABLED", "true")

    def unexpected_client(*args, **kwargs):
        raise AssertionError("A legacy smoke run cannot open a chat connection.")

    monkeypatch.setattr(httpx, "AsyncClient", unexpected_client)
    with pytest.raises(DomainError, match="approved CVE chat smoke command"):
        await smoke(provider="openai")


def test_default_mock_and_live_profile_are_separate():
    assert load_settings(Path("configs") / "default.toml").provider == "mock"
    live = load_settings(Path("configs") / "openrouter-smoke.toml")
    assert live.provider == "openai"
    assert live.output_format == "json_object"
    assert live.reasoning_enabled is False
    assert all(
        agent.model == "nvidia/nemotron-3.5-lightning:free" for agent in live.agents.values()
    )


@pytest.mark.parametrize("output_format", ["json_schema", "json_object"])
async def test_provider_output_modes(output_format, monkeypatch):
    settings = load_settings(Path("configs") / "default.toml")
    settings.output_format = output_format
    real_client = httpx.AsyncClient
    final = AgentTurn(
        final=AgentResult(claims=[Claim(text="No evidence was supplied.", evidence_gap=True)])
    )

    def respond(request):
        body = json.loads(request.content)
        assert body["response_format"]["type"] == output_format
        return httpx.Response(
            200,
            json={
                "id": "test-request",
                "model": "test-model",
                "choices": [{"message": {"content": final.model_dump_json()}}],
                "usage": {"total_tokens": 10},
            },
        )

    def client(*args, **kwargs):
        return real_client(*args, **kwargs, transport=httpx.MockTransport(respond))

    monkeypatch.setattr(httpx, "AsyncClient", client)
    provider = OpenAIProvider(
        "test-only-key",
        "https://openrouter.ai/api/v1",
        10,
        budget=ChatBudget(Decimal("0"), Decimal("0")),
    )
    assert await provider.turn("evidence", settings, {"evidence": []}) == final
    assert provider.last_request_id == "test-request"
    assert provider.response_model == "test-model"


@pytest.mark.parametrize(
    ("citation_error", "expected_error"),
    [
        ("missing", "INVALID_MODEL_RESPONSE"),
        ("unknown_id", "INVALID_CITATION"),
        ("altered_quote", "INVALID_CITATION"),
        ("repair_missing", None),
        ("repair_unknown_id", None),
        (None, None),
    ],
)
async def test_cve_openrouter_citations_and_review(citation_error, expected_error, monkeypatch):
    monkeypatch.setenv("CAPSTONE_APPROVAL_SECRET", "disposable-test-approval-signing-key")
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-only-key")
    monkeypatch.setenv("OPENROUTER_CHAT_ENABLED", "true")
    monkeypatch.setenv("OPENROUTER_EMBEDDING_MODE", "hash")
    settings = load_settings(Path("configs/cve-intelligence.toml"))
    settings.provider = "openai"
    settings.transport = "inprocess"
    settings.agent_turns = 3
    settings.max_rounds = 0
    budget = ChatBudget(Decimal("0"), Decimal("0"))
    client = httpx.AsyncClient
    calls = []
    usage = {"total_tokens": 140, "cost": 0.0001}

    def respond(request):
        assert request.url.path == "/api/v1/chat/completions"
        body = json.loads(request.content)
        context = json.loads(body["messages"][1]["content"].split("\n", 1)[1].rsplit("\n", 1)[0])
        calls.append(context)
        runbook = next(p for p in context["evidence"] if p["source"] == "fixture:finance-runbook")
        reference = runbook["id"]
        assert reference.startswith("E") and reference[1:].isdigit()
        definitions = body["response_format"]["json_schema"]["schema"]["$defs"]
        assert reference in definitions["Citation"]["properties"]["passage_id"]["enum"]
        assert definitions["Claim"]["anyOf"][0]["properties"]["citations"]["minItems"] == 1

        problem = citation_error
        if problem and problem.startswith("repair_"):
            problem = problem.removeprefix("repair_") if len(calls) == 1 else None
        claim = {"text": "The finance runbook requires two healthy replicas."}
        if problem != "missing":
            claim["citations"] = [
                {
                    "passage_id": "E99" if problem == "unknown_id" else reference,
                    "quote": "requires ten healthy replicas"
                    if problem == "altered_quote"
                    else "requires two healthy replicas",
                }
            ]
        if citation_error is None and len(calls) == 1:
            result = {
                "tool_call": {
                    "name": "evidence.get_passage",
                    "arguments": {
                        "case_id": context["plan"]["case_input"]["case_id"],
                        "passage_id": reference,
                    },
                }
            }
        else:
            result = {
                "final": {
                    "claims": [claim],
                    "ranking": ["rolling", "offline"],
                    "no_substantiated_flaw": True,
                }
            }
        return httpx.Response(
            200,
            json={
                "id": f"test-response-{len(calls)}",
                "model": "qwen/qwen3.7-plus",
                "choices": [{"message": {"content": json.dumps(result)}}],
                "usage": usage,
            },
        )

    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kwargs: client(**kwargs, transport=httpx.MockTransport(respond)),
    )
    async with create_runtime(settings, memory=True, chat_budget=budget) as runtime:
        case = await seed_example(runtime.tools.services, "test")
        case.request.agents = []
        await runtime.repository.save_case(case)

        if expected_error:
            with pytest.raises(DomainError) as error:
                await runtime.run("test", case.id)
            assert error.value.code == expected_error
            failed = await runtime.repository.get_case("test", case.id)
            assert failed.status == "failed" and failed.record_id is None
            events = await runtime.repository.events("test", case.id)
            model_calls = [event for event in events if event.kind == "model_call"]
            assert len(calls) == len(model_calls) == 2
            for index, model_call in enumerate(model_calls, 1):
                assert model_call.data["usage"] == usage
                assert model_call.data["request_id"] == f"test-response-{index}"
                assert model_call.data["error"] == expected_error
            assert (
                calls[1]["observations"][0]["validation_errors"][0]["validator"] == expected_error
            )
            return

        pending = await runtime.run("test", case.id)
        assert pending.status == "awaiting_review" and pending.payload.status == "READY"
        assert pending.record_id is None
        assert {
            check.rule_id: check.status
            for check in pending.payload.rule_results
            if check.option_id == "rolling"
        } == {
            "availability": "PASS",
            "containment_deadline": "PASS",
            "patch_deadline": "PASS",
            "rollback": "PASS",
        }
        observation = calls[1]["observations"][0]
        if citation_error is None:
            assert observation["untrusted_data"]["id"] == calls[0]["evidence"][0]["id"]
        else:
            assert observation["validation_errors"][0]["validator"] == (
                "INVALID_MODEL_RESPONSE"
                if citation_error == "repair_missing"
                else "INVALID_CITATION"
            )
        reference = calls[2]["reviews"][0]["claims"][0]["citations"][0]["passage_id"]
        assert reference == calls[0]["evidence"][0]["id"]
        _, report = await CaseService(runtime).export("test", case.id)
        citation = pending.payload.rationale[0].citations[0]
        assert len(citation.passage_id) == 64
        assert f"passage {citation.passage_id}" in report and "source unavailable" not in report

        recorded = await runtime.review(
            "test",
            case.id,
            ReviewRequest(
                action="approve",
                reason="Reviewed synthetic plan.",
                payload_hash=pending.payload_hash,
            ),
            reviewer="test",
        )
        assert recorded.status == "recorded" and recorded.record_id
        assert len(calls) == 4
