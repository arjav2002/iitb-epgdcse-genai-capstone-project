from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CVE_", env_file=".env", extra="ignore")

    database_url: str
    api_host: Literal["127.0.0.1", "0.0.0.0"] = "127.0.0.1"
    openrouter_api_key: SecretStr | None = None
    openrouter_url: str = "https://openrouter.ai/api/v1"
    model_id: Literal["openai/gpt-6-sol"] = "openai/gpt-6-sol"
    model_timeout_seconds: float = Field(default=30, gt=0, le=120)
    model_max_attempts: int = Field(default=3, ge=1, le=3)
    model_max_output_tokens: int = Field(default=1200, ge=128, le=8192)
