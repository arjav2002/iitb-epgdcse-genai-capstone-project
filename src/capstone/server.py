"""Graph factory for the LangGraph server (`langgraph dev`, `langgraph up`).

The server supplies the checkpointer and the store, so the graph compiles without them.
MCP tools load only when a run executes. The graph topology does not depend on the tools.
The server's store index (`langgraph.json` -> `store.index`) embeds with `embed_texts`, the
model of `memory.index` in the JSON settings. Keep `dims` the same in both files.
"""

import os
from contextlib import asynccontextmanager

from langgraph_sdk.runtime import ServerRuntime

from capstone import inference, logs, metrics, tracing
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
        callbacks=tracing.callbacks(settings),
        metadata={"config_version": settings.version, "graph": settings.graph},
    )


async def embed_texts(texts: list[str]) -> list[list[float]]:
    settings = load_settings(os.environ.get("CAPSTONE_CONFIG", "configs/base.json"))
    if settings.memory.index is None:
        raise RuntimeError("memory.index is not set, but langgraph.json has a store index")
    model = inference.DeployedEmbeddings(
        settings.memory.index.embedding, caller="store", config=settings.inference
    )
    return await model.aembed_documents(texts)
