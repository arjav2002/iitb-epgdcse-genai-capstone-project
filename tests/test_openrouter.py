import json
from decimal import Decimal
from pathlib import Path

import httpx
import pytest

from capstone.cli import smoke
from capstone.core.config import load_settings
from capstone.core.security import DomainError
from capstone.modules.deliberation.models.decision import AgentResult, AgentTurn, Claim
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
