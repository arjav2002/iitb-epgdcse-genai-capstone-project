"""Traces of every model call and tool call, as the guide asks: LangSmith or self-hosted Langfuse.

Both connect as LangChain callbacks on the graph run, so they also see the calls inside each
agent. Secrets are removed before a trace leaves the process. Keys come from the environment:
LangSmith uses `LANGSMITH_API_KEY`; Langfuse uses `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_SECRET_KEY`,
and `LANGFUSE_HOST`."""

from functools import cache
from typing import Any

from capstone import guardrails
from capstone.settings import Settings


def mask(data: Any, **_: Any) -> Any:
    if isinstance(data, str):
        return guardrails.scrub(data)
    if isinstance(data, dict):
        return {k: mask(v) for k, v in data.items()}
    if isinstance(data, list | tuple):
        return [mask(v) for v in data]
    return data


@cache
def _langsmith(project: str):
    from langchain_core.tracers import LangChainTracer
    from langsmith import Client

    return LangChainTracer(project_name=project, client=Client(hide_inputs=mask, hide_outputs=mask))


@cache
def _langfuse():
    from langfuse import Langfuse
    from langfuse.langchain import CallbackHandler

    Langfuse(mask=mask)
    return CallbackHandler()


def callbacks(settings: Settings) -> list:
    backend = settings.tracing.backend
    if backend == "langsmith":
        return [_langsmith(settings.tracing.project)]
    if backend == "langfuse":
        return [_langfuse()]
    return []


def metadata(settings: Settings, thread_id: str) -> dict:
    """Groups the traces of one thread. Langfuse reads `langfuse_session_id`."""
    return {
        "thread_id": thread_id,
        "langfuse_session_id": thread_id,
        "config_version": settings.version,
        "graph": settings.graph,
    }


def flush(settings: Settings) -> None:
    if settings.tracing.backend == "langfuse":
        from langfuse import get_client

        get_client().flush()
    elif settings.tracing.backend == "langsmith":
        _langsmith(settings.tracing.project).wait_for_futures()
