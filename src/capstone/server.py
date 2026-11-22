"""Graph factory for the LangGraph server (`langgraph dev`, `langgraph up`).

The server supplies the checkpointer and the store, so the graph compiles without them.
MCP tools load only when a run executes. The graph topology does not depend on the tools.
A run that sends no `configurable.user_id` gets the `anonymous` user, because the LangMem
session memory tools need one.
"""

import os
from contextlib import asynccontextmanager

from langgraph_sdk.runtime import ServerRuntime

from capstone import logs, memory, metrics, tracing
from capstone.graph import build
from capstone.runtime import default_models
from capstone.settings import load_settings
from capstone.tools import load_tools


@asynccontextmanager
async def graph(runtime: ServerRuntime):
    logs.configure(os.environ.get("CAPSTONE_LOG_LEVEL", "INFO"))
    metrics.enable()
    settings = load_settings(os.environ.get("CAPSTONE_CONFIG", "configs/base.json"))
    tools = await load_tools(settings) if runtime.execution_runtime else []
    compiled = build(settings, default_models(settings), tools).compile()
    yield compiled.with_config(
        configurable={"user_id": memory.ANONYMOUS},
        callbacks=tracing.callbacks(settings),
        metadata={"config_version": settings.version, "graph": settings.graph},
    )
