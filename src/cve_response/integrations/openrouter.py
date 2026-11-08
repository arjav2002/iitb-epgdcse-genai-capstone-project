import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import TypeVar

import httpx
from pydantic import BaseModel, Field, ValidationError

from cve_response.core.config import Settings

logger = logging.getLogger(__name__)
OutputModel = TypeVar("OutputModel", bound=BaseModel)


class ModelNotConfiguredError(Exception):
    pass


class ModelUnavailableError(Exception):
    pass


class ModelResponseError(Exception):
    pass


class ModelMessage(BaseModel):
    content: str = Field(min_length=1)


class ModelChoice(BaseModel):
    message: ModelMessage


class ModelUsage(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0


class ModelEnvelope(BaseModel):
    choices: list[ModelChoice] = Field(min_length=1)
    usage: ModelUsage = Field(default_factory=ModelUsage)


class OpenRouterClient:
    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.settings = settings
        self.http_client = http_client
        self.sleep = sleep

    async def generate_structured(
        self,
        messages: list[dict[str, str]],
        output_schema: type[OutputModel],
    ) -> OutputModel:
        key = self.settings.openrouter_api_key
        if key is None or not key.get_secret_value():
            raise ModelNotConfiguredError("CVE_OPENROUTER_API_KEY is required for model calls")

        request_body: dict[str, object] = {
            "model": self.settings.model_id,
            "messages": messages,
            "max_tokens": self.settings.model_max_output_tokens,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": output_schema.__name__,
                    "strict": True,
                    "schema": output_schema.model_json_schema(),
                },
            },
        }
        started = time.perf_counter()
        for attempt in range(self.settings.model_max_attempts):
            try:
                response = await self.http_client.post(
                    f"{self.settings.openrouter_url.rstrip('/')}/chat/completions",
                    headers={"Authorization": f"Bearer {key.get_secret_value()}"},
                    json=request_body,
                    timeout=self.settings.model_timeout_seconds,
                )
            except (httpx.TimeoutException, httpx.TransportError) as error:
                if attempt + 1 == self.settings.model_max_attempts:
                    raise ModelUnavailableError("OpenRouter is unavailable") from error
                await self.sleep(2**attempt)
                continue

            if response.status_code == 429 or response.status_code >= 500:
                if attempt + 1 == self.settings.model_max_attempts:
                    raise ModelUnavailableError("OpenRouter is unavailable")
                await self.sleep(2**attempt)
                continue
            if response.is_error:
                raise ModelResponseError(f"OpenRouter returned HTTP {response.status_code}")

            try:
                envelope = ModelEnvelope.model_validate_json(response.text)
                result = output_schema.model_validate_json(envelope.choices[0].message.content)
            except ValidationError as error:
                raise ModelResponseError(
                    "OpenRouter returned an invalid structured response"
                ) from error
            logger.info(
                "model_call_completed",
                extra={
                    "model": self.settings.model_id,
                    "input_tokens": envelope.usage.prompt_tokens,
                    "output_tokens": envelope.usage.completion_tokens,
                    "latency_ms": round((time.perf_counter() - started) * 1000),
                },
            )
            return result
        raise ModelUnavailableError("OpenRouter is unavailable")
