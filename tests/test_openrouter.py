import json
from pathlib import Path

import httpx
import pytest

from capstone.cli import smoke
from capstone.core.config import load_settings
from capstone.modules.deliberation.models.decision import AgentResult, AgentTurn, Citation, Claim
from capstone.modules.deliberation.services.providers import OpenAIProvider


async def test_live_smoke_uses_provider_for_every_agent(monkeypatch, tmp_path):
    monkeypatch.setenv("CAPSTONE_CONFIG", str(Path("configs") / "openrouter-smoke.toml"))
    monkeypatch.setenv("CAPSTONE_MODEL_KEY", "test-only-key")
    monkeypatch.setenv("CAPSTONE_MODEL_URL", "https://openrouter.ai/api/v1")
    calls = []
    real_client = httpx.AsyncClient

    def respond(request):
        body = json.loads(request.content)
        assert request.url.path.endswith("/chat/completions")
        assert body["response_format"]["type"] == "json_object"
        assert body["model"] == "test/model:free"
        assert body["reasoning"] == {"enabled": False}
        assert "No tool calls are allowed" in body["messages"][0]["content"]
        role = body["messages"][0]["content"].split("You are the ", 1)[1].split(" role ", 1)[0]
        context = json.loads(
            body["messages"][1]["content"]
            .partition("\n")[2]
            .rsplit("\nEND UNTRUSTED CONTEXT", 1)[0]
        )
        passage = context["evidence"][0]
        final = AgentResult(
            claims=[
                Claim(
                    text="Option one is ready for this wiring test.",
                    citations=[Citation(passage_id=passage["id"], quote=passage["text"])],
                )
            ],
            ranking=["one", "two"] if role in {"proposer", "decider"} else [],
            no_substantiated_flaw=role == "critic",
        )
        calls.append(role)
        return httpx.Response(
            200,
            json={
                "id": f"test-request-{role}",
                "model": "test/model:free",
                "choices": [{"message": {"content": AgentTurn(final=final).model_dump_json()}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        )

    def client(*args, **kwargs):
        return real_client(*args, **kwargs, transport=httpx.MockTransport(respond))

    monkeypatch.setattr(httpx, "AsyncClient", client)
    report = tmp_path / "proof.json"
    result = await smoke(approve=True, model="test/model:free", report=report)
    assert result["provider"] == "openai"
    assert result["status"] == "recorded"
    assert calls == ["proposer", "evidence", "risk", "feasibility", "critic", "decider"]
    assert result["model_calls"] == 6
    assert len(result["request_ids"]) == 6
    assert result["checkpoint_saved"]
    assert "human" in result["nodes_completed"]
    assert "action" in result["nodes_completed"]
    assert "test-only-key" not in report.read_text()


async def test_live_smoke_requires_key(monkeypatch):
    monkeypatch.delenv("CAPSTONE_MODEL_KEY", raising=False)
    with pytest.raises(RuntimeError, match="CAPSTONE_MODEL_KEY is required"):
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
    provider = OpenAIProvider("test-only-key", "https://openrouter.ai/api/v1", 10)
    assert await provider.turn("evidence", settings, {"evidence": []}) == final
    assert provider.last_request_id == "test-request"
    assert provider.response_model == "test-model"
