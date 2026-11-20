import os
from typing import Literal

from pydantic import Field, SecretStr

from capstone.core.models import StrictModel


class ModelSettings(StrictModel):
    embedding_model: str = "openai/text-embedding-3-small"
    embedding_mode: Literal["hash", "openrouter"] = "hash"
    chat_model: str = "qwen/qwen3.7-plus"
    chat_enabled: bool = False
    temperature: float = Field(default=0, ge=0, le=2)
    max_tokens: int = Field(default=768, ge=128, le=768)
    timeout_seconds: float = Field(default=30, gt=0, le=60)
    api_key: SecretStr = SecretStr("")

    @classmethod
    def from_env(cls) -> "ModelSettings":
        return cls.model_validate(
            {
                field: os.environ[env]
                for field, env in {
                    "embedding_model": "OPENROUTER_EMBEDDING_MODEL",
                    "embedding_mode": "OPENROUTER_EMBEDDING_MODE",
                    "chat_model": "OPENROUTER_CHAT_MODEL",
                    "chat_enabled": "OPENROUTER_CHAT_ENABLED",
                    "temperature": "OPENROUTER_CHAT_TEMPERATURE",
                    "max_tokens": "OPENROUTER_CHAT_MAX_TOKENS",
                    "timeout_seconds": "OPENROUTER_TIMEOUT_SECONDS",
                    "api_key": "OPENROUTER_API_KEY",
                }.items()
                if env in os.environ
            }
        )
