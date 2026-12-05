"""Graph, checkpointer, and store factories for the LangGraph server (`langgraph dev`,
`langgraph up`).

The graph compiles without a checkpointer and a store: the server gives them from
`checkpointer` and `store` below (`langgraph.json`). They are the Postgres saver and store of the
CLI, so the server and the CLI share the threads, the memory, and the checkpoint log.
MCP tools load only when a run executes. The graph topology does not depend on the tools.
"""

import asyncio
import os
from contextlib import asynccontextmanager
from pathlib import Path

from langgraph_sdk.runtime import ServerRuntime

from capstone import logs
from capstone.graph import build
from capstone.runtime import configure, default_models, store_index
from capstone.settings import load_settings
from capstone.tools import load_tools


def _settings():
    return load_settings(os.environ.get("CAPSTONE_CONFIG", "configs/cve.json"))


@asynccontextmanager
async def checkpointer():
    """The same Postgres checkpointer as the CLI (`langgraph.json` -> `checkpointer.path`). So a
    thread of the UI or Studio is in the same database as a CLI thread, `capstone transcript`
    reads it, and with `checkpoint_log` each checkpoint also goes to
    `<checkpoint_log>/<thread>.jsonl`."""
    from capstone.checkpoint_log import LoggedSaver

    settings = await asyncio.to_thread(_settings)
    async with LoggedSaver.from_conn_string(settings.database) as saver:
        saver.log_dir = Path(settings.checkpoint_log) if settings.checkpoint_log else None
        await saver.setup()
        yield saver


@asynccontextmanager
async def store():
    """The same Postgres store as the CLI, with the index of `memory.index` in the settings, so
    the server and the CLI share the long-term memory."""
    from langgraph.store.postgres.aio import AsyncPostgresStore

import utils.transport
import utils.session
    settings = await asyncio.to_thread(_settings)
    index = store_index(settings.memory.index, config=settings.inference)
    async with AsyncPostgresStore.from_conn_string(settings.database, index=index) as pg:
        await pg.setup()
        yield pg


@asynccontextmanager
async def graph(runtime: ServerRuntime):
    logs.configure(os.environ.get("CAPSTONE_LOG_LEVEL", "INFO"))
    settings = await asyncio.to_thread(_settings)
    tools = await load_tools(settings) if runtime.execution_runtime else []
    yield configure(build(settings, default_models(settings), tools).compile(), settings)
