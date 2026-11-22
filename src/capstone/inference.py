"""One module for every model call: chat, embeddings, and rerank.

All calls go to deployed models through OpenRouter. No model runs on this machine. Each call
logs one `model_usage` event (kind, model, caller, tokens, cost, seconds), so token usage for
agents, the judge, the guard, and RAG is in one log stream.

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

log = get_logger("capstone.inference")

BASE_URL = "https://openrouter.ai/api/v1"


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


def chat_model(name: str, *, max_tokens: int = 4000, timeout: int = 90, temperature: float = 0):
    """A deployed chat model. `timeout` is in seconds."""
    from langchain.chat_models import init_chat_model

    return init_chat_model(
        name,
        model_provider="openrouter",
        max_tokens=max_tokens,
        timeout=timeout * 1000,  # langchain-openrouter takes milliseconds
        temperature=temperature,
        callbacks=[UsageCallback(name)],
    )


def _post(path: str, body: dict[str, Any], timeout: float) -> dict[str, Any]:
    key = os.environ.get("OPENROUTER_API_KEY", "")
    if not key:
        raise RuntimeError("OPENROUTER_API_KEY is not set")
    response = httpx.post(
        os.environ.get("OPENROUTER_BASE_URL", BASE_URL).rstrip("/") + path,
        json=body,
        headers={"Authorization": f"Bearer {key}", "X-Title": "capstone"},
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()


def _input_tokens(usage: dict[str, Any]) -> int:
    return int(usage.get("prompt_tokens") or usage.get("total_tokens") or 0)


def embed(
    texts: list[str], model: str, *, caller: str = "", timeout: float = 60, batch: int = 64
) -> list[list[float]]:
    """Embeddings from a deployed model, in the same order as `texts`."""
    vectors: list[list[float]] = []
    for start in range(0, len(texts), batch):
        part = texts[start : start + batch]
        began = time.monotonic()
        data = _post("/embeddings", {"model": model, "input": part}, timeout)
        usage = data.get("usage") or {}
        record(
            "embedding",
            model,
            caller=caller,
            inputs=len(part),
            input_tokens=_input_tokens(usage),
            cost=usage.get("cost"),
            seconds=round(time.monotonic() - began, 3),
        )
        vectors.extend(item["embedding"] for item in sorted(data["data"], key=lambda d: d["index"]))
    return vectors


def rerank(
    query: str, documents: list[str], model: str, *, caller: str = "", timeout: float = 60
) -> list[float]:
    """A relevance score from 0 to 1 for each document, in the same order as `documents`."""
    if not documents:
        return []
    began = time.monotonic()
    data = _post("/rerank", {"model": model, "query": query, "documents": documents}, timeout)
    usage = data.get("usage") or {}
    record(
        "rerank",
        model,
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

    def __init__(self, model: str, *, caller: str = "", timeout: float = 60):
        self.model, self.caller, self.timeout = model, caller, timeout

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return embed(texts, self.model, caller=self.caller, timeout=self.timeout)

    def embed_query(self, text: str) -> list[float]:
        return self.embed_documents([text])[0]
