"""One module for every model call: chat, embeddings, and rerank.

The JSON `inference` section chooses where each model runs: a deployed provider with an API
key (OpenRouter by default), or a local OpenAI-compatible server (Ollama, vLLM, LM Studio). Each
call logs one `model_usage` event (kind, model, provider, caller, tokens, cost, seconds), so token
usage for agents, the judge, the guard, and RAG is in one log stream.

The engine passes its settings. A separate process, for example an MCP server, reads the
`inference` section of the JSON file in `CAPSTONE_CONFIG`, or uses OpenRouter when it is not set.

The embedding and rerank functions need only `httpx` and `langchain-core`. The MCP servers can
import them without the agent stack. `chat_model` imports the chat provider when it is called."""

import os
import time
from typing import Any
from uuid import UUID

import httpx
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.embeddings import Embeddings
from langchain_core.outputs import LLMResult

from capstone.logs import get_logger
from capstone.settings import Inference, Provider, load_settings

log = get_logger("capstone.inference")

_config: Inference | None = None


def current() -> Inference:
    """The inference settings of this process (see the module docstring)."""
    global _config
    if _config is None:
        path = os.environ.get("CAPSTONE_CONFIG")
        _config = load_settings(path).inference if path else Inference()
    return _config


def endpoint(model: str, config: Inference | None = None) -> tuple[str, Provider, str]:
    """The provider name, the provider, and the API key for `model`."""
    name, provider = (config or current()).route(model)
    key = ""
    if provider.api_key_env:
        key = os.environ.get(provider.api_key_env, "")
        if not key:
            raise RuntimeError(f"{provider.api_key_env} is not set")
    return name, provider, key


def record(
    kind: str,
    model: str,
    *,
    caller: str = "",
    input_tokens: int = 0,
    output_tokens: int = 0,
    cost: float | None = None,
    seconds: float | None = None,
    **extra: Any,
) -> None:
    """The one usage event. Every model call goes through here."""
    log.info(
        "model_usage",
        kind=kind,
        model=model,
        caller=caller,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=input_tokens + output_tokens,
        cost=cost,
        seconds=seconds,
        **extra,
    )


def caller_of(metadata: dict[str, Any] | None) -> str:
    """The graph path of a call, for example `researcher|model`, from LangGraph metadata."""
    metadata = metadata or {}
    namespace = metadata.get("langgraph_checkpoint_ns") or ""
    if namespace:
        return "|".join(part.split(":")[0] for part in namespace.split("|"))
    return metadata.get("langgraph_node") or ""


class UsageCallback(BaseCallbackHandler):
    """Attached to every chat model, so each call logs usage wherever it is made."""

    def __init__(self, name: str):
        self.name = name
        self.calls: dict[UUID, tuple[float, str, str]] = {}

    def on_chat_model_start(self, serialized, messages, *, run_id, metadata=None, **kwargs):
        metadata = metadata or {}
        self.calls[run_id] = (
            time.monotonic(),
            caller_of(metadata),
            str(metadata.get("thread_id", "")),
        )

    def on_llm_end(self, response: LLMResult, *, run_id, **kwargs):
        started, caller, thread_id = self.calls.pop(run_id, (None, "", ""))
        usage: dict[str, Any] = {}
        meta: dict[str, Any] = {}
        for generations in response.generations:
            for generation in generations:
                message = getattr(generation, "message", None)
                usage = getattr(message, "usage_metadata", None) or usage
                meta = getattr(message, "response_metadata", None) or meta
        token_usage = meta.get("token_usage") or {}
        record(
            "chat",
            meta.get("model_name") or self.name,
            caller=caller,
            thread_id=thread_id,
            input_tokens=usage.get("input_tokens", 0),
            output_tokens=usage.get("output_tokens", 0),
            cost=meta.get("cost", token_usage.get("cost")),
            seconds=round(time.monotonic() - started, 3) if started else None,
        )

    def on_llm_error(self, error: BaseException, *, run_id, **kwargs):
        started, caller, thread_id = self.calls.pop(run_id, (None, "", ""))
        log.warning(
            "model_error",
            kind="chat",
            model=self.name,
            caller=caller,
            thread_id=thread_id,
            error=type(error).__name__,
            seconds=round(time.monotonic() - started, 3) if started else None,
        )


def chat_model(
    name: str,
    *,
    max_tokens: int = 4000,
    timeout: int = 90,
    temperature: float = 0,
    max_retries: int = 2,
    config: Inference | None = None,
):
    """A chat model, from the provider that `config` gives for it. `timeout` is in seconds."""
    from langchain.chat_models import init_chat_model

    _, provider, key = endpoint(name, config)
    common = {"max_tokens": max_tokens, "temperature": temperature, "max_retries": max_retries}
    if provider.kind == "openrouter":
        return init_chat_model(
            name,
            model_provider="openrouter",
            api_key=key,
            base_url=provider.base_url,
            timeout=timeout * 1000,  # langchain-openrouter takes milliseconds
            callbacks=[UsageCallback(name)],
            **common,
        )
    return init_chat_model(
        name,
        model_provider="openai",
        api_key=key or "not-needed",  # a local server needs no key, but the client wants one
        base_url=provider.base_url,
        timeout=timeout,
        callbacks=[UsageCallback(name)],
        **common,
    )


def _post(
    path: str, model: str, body: dict[str, Any], timeout: float, config: Inference | None
) -> tuple[str, dict[str, Any]]:
    """POST to the model's provider. Returns the provider name and the JSON reply."""
    name, provider, key = endpoint(model, config)
    headers = {"X-Title": "capstone", **({"Authorization": f"Bearer {key}"} if key else {})}
    response = httpx.post(
        provider.base_url.rstrip("/") + path,
        json={"model": model, **body},
        headers=headers,
        timeout=timeout,
    )
    response.raise_for_status()
    return name, response.json()


def _input_tokens(usage: dict[str, Any]) -> int:
    return int(usage.get("prompt_tokens") or usage.get("total_tokens") or 0)


def embed(
    texts: list[str],
    model: str,
    *,
    caller: str = "",
    timeout: float = 60,
    batch: int = 64,
    config: Inference | None = None,
) -> list[list[float]]:
    """Embeddings, in the same order as `texts`."""
    vectors: list[list[float]] = []
    for start in range(0, len(texts), batch):
        part = texts[start : start + batch]
        began = time.monotonic()
        provider, data = _post("/embeddings", model, {"input": part}, timeout, config)
        usage = data.get("usage") or {}
        record(
            "embedding",
            model,
            provider=provider,
            caller=caller,
            inputs=len(part),
            input_tokens=_input_tokens(usage),
            cost=usage.get("cost"),
            seconds=round(time.monotonic() - began, 3),
        )
        vectors.extend(item["embedding"] for item in sorted(data["data"], key=lambda d: d["index"]))
    return vectors


def rerank(
    query: str,
    documents: list[str],
    model: str,
    *,
    caller: str = "",
    timeout: float = 60,
    config: Inference | None = None,
) -> list[float]:
    """A relevance score from 0 to 1 for each document, in the same order as `documents`."""
    if not documents:
        return []
    began = time.monotonic()
    body = {"query": query, "documents": documents}
    provider, data = _post("/rerank", model, body, timeout, config)
    usage = data.get("usage") or {}
    record(
        "rerank",
        model,
        provider=provider,
        caller=caller,
        inputs=len(documents),
        input_tokens=_input_tokens(usage),
        search_units=usage.get("search_units"),
        cost=usage.get("cost"),
        seconds=round(time.monotonic() - began, 3),
    )
    scores = [0.0] * len(documents)
    for result in data.get("results", []):
        scores[result["index"]] = float(result["relevance_score"])
    return scores


class DeployedEmbeddings(Embeddings):
    """The LangChain `Embeddings` interface over `embed`."""

    def __init__(
        self,
        model: str,
        *,
        caller: str = "",
        timeout: float = 60,
        config: Inference | None = None,
    ):
        self.model, self.caller, self.timeout, self.config = model, caller, timeout, config

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return embed(
            texts, self.model, caller=self.caller, timeout=self.timeout, config=self.config
        )

    def embed_query(self, text: str) -> list[float]:
        return self.embed_documents([text])[0]
