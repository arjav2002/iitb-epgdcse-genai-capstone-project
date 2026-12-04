"""Traces of every model call and tool call in LangSmith, as the guide asks.

The tracer connects as a LangChain callback on the graph run, so it also sees the calls inside
each agent. Secrets are removed before a trace leaves the process. The key comes from
`LANGSMITH_API_KEY`."""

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


def callbacks(settings: Settings) -> list:
    if settings.tracing.backend == "langsmith":
        return [_langsmith(settings.tracing.project)]
    return []


def flush(settings: Settings) -> None:
    if settings.tracing.backend == "langsmith":
        _langsmith(settings.tracing.project).wait_for_futures()
