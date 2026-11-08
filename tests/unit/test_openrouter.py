import httpx
import pytest
from pydantic import BaseModel, SecretStr

from cve_response.core.config import Settings
from cve_response.integrations.openrouter import (
    ModelNotConfiguredError,
    ModelResponseError,
    ModelUnavailableError,
    OpenRouterClient,
)

DATABASE_URL = "postgresql+asyncpg://localhost/test"


class Summary(BaseModel):
    text: str


async def no_sleep(delay: float) -> None:
    assert delay >= 0


def valid_response() -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": '{"text":"fixture summary"}'}}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 4},
        },
    )


async def test_model_adapter_parses_validated_response() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/chat/completions"
        assert request.headers["Authorization"] == "Bearer test-only-key"
        assert '"model":"openai/gpt-6-sol"' in request.content.decode()
        return valid_response()

    settings = Settings(database_url=DATABASE_URL, openrouter_api_key=SecretStr("test-only-key"))
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        model = OpenRouterClient(settings, client)

        result = await model.generate_structured([{"role": "user", "content": "fixture"}], Summary)

    assert result.text == "fixture summary"


async def test_model_adapter_requires_key() -> None:
    settings = Settings(database_url=DATABASE_URL)
    async with httpx.AsyncClient() as client:
        model = OpenRouterClient(settings, client)

        with pytest.raises(ModelNotConfiguredError):
            await model.generate_structured([{"role": "user", "content": "fixture"}], Summary)


async def test_model_adapter_times_out_without_network() -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("test timeout", request=request)

    settings = Settings(
        database_url=DATABASE_URL,
        openrouter_api_key=SecretStr("test-only-key"),
        model_max_attempts=1,
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(timeout)) as client:
        model = OpenRouterClient(settings, client)

        with pytest.raises(ModelUnavailableError):
            await model.generate_structured([{"role": "user", "content": "fixture"}], Summary)


async def test_model_adapter_retries_rate_limit() -> None:
    calls = [0]

    def respond(request: httpx.Request) -> httpx.Response:
        calls[0] += 1
        return httpx.Response(429) if calls[0] == 1 else valid_response()

    settings = Settings(
        database_url=DATABASE_URL,
        openrouter_api_key=SecretStr("test-only-key"),
        model_max_attempts=2,
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        model = OpenRouterClient(settings, client, sleep=no_sleep)

        result = await model.generate_structured([{"role": "user", "content": "fixture"}], Summary)

    assert calls[0] == 2
    assert result.text == "fixture summary"


async def test_model_adapter_rejects_invalid_content() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "invalid"}}]})

    settings = Settings(database_url=DATABASE_URL, openrouter_api_key=SecretStr("test-only-key"))
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        model = OpenRouterClient(settings, client)

        with pytest.raises(ModelResponseError):
            await model.generate_structured([{"role": "user", "content": "fixture"}], Summary)
