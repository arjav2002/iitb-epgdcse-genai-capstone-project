"""Open the models, MCP tools, checkpointer, and store; run, resume, and inspect threads.

The graph is a plain compiled LangGraph graph. `configure` gives it the same run settings in
the CLI and on the LangGraph server (`capstone.server`)."""

import json
import time
from contextlib import asynccontextmanager
from functools import partial
from pathlib import Path
from typing import Any
from uuid import UUID

from langchain_core.callbacks import AsyncCallbackHandler
from langchain_core.tools import BaseTool
from langgraph.callbacks import GraphCallbackHandler, GraphInterruptEvent

from capstone import inference, memory, tracing
from capstone.graph import Models, build
from capstone.logs import get_logger
from capstone.settings import Index, Inference, Settings
from capstone.tools import load_tools

log = get_logger("capstone.runtime")
RECURSION_LIMIT = 60


def chat_model(settings: Settings, name: str):
    return inference.chat_model(
        name,
        max_tokens=settings.models.max_tokens,
        timeout=settings.models.timeout,
        max_retries=settings.models.max_retries,
        config=settings.inference,
    )


def default_models(settings: Settings) -> Models:
    guard, memory = settings.models.guard, settings.models.memory
    return Models(
        default=chat_model(settings, settings.models.default),
        guard=chat_model(settings, guard) if guard else None,
        memory=chat_model(settings, memory) if memory else None,
    )


def store_index(
    index: Index | None, embeddings=None, config: Inference | None = None
) -> dict | None:
    """The store's vector index. `embeddings` replaces the model (for tests)."""
    if index is None:
        return None
    embed = embeddings or partial(inference.embed, model=index.embedding, config=config)
    return {"dims": index.dims, "embed": embed, "fields": index.fields}


@asynccontextmanager
async def persistence(database: str, index: dict | None = None, checkpoint_log: str = ""):
    """Postgres for the checkpoints and the long-term store, everywhere: development, tests, and
    Docker. The URL has no password; libpq reads it from `PGPASSWORD` or the pgpass file. With
    `checkpoint_log`, each checkpoint also goes to a JSONL file (`capstone.checkpoint_log`)."""
    from langgraph.store.postgres.aio import AsyncPostgresStore

    from capstone.checkpoint_log import LoggedSaver

    if not database.startswith(("postgres://", "postgresql://")):
        raise ValueError("database must be a postgresql:// URL")
    saver_cm = LoggedSaver.from_conn_string(database)
    store_cm = AsyncPostgresStore.from_conn_string(database, index=index)
    async with saver_cm as saver, store_cm as store:
        saver.log_dir = Path(checkpoint_log) if checkpoint_log else None
        await saver.setup()
        await store.setup()
        yield saver, store


def jsonable(value: Any) -> Any:
    return json.loads(json.dumps(value, default=lambda o: getattr(o, "__dict__", str(o))))


class RunLog(AsyncCallbackHandler, GraphCallbackHandler):
    """Logs `run_end` for each graph run, in the CLI and on the LangGraph
    server. `capstone.metrics` counts the runs from `run_end`."""

    def __init__(self):
        self.started: dict[UUID, tuple[float, str | None]] = {}
        self.paused: set[UUID] = set()

    def on_interrupt(self, event: GraphInterruptEvent) -> None:
        if event.run_id is not None:
            self.paused.add(event.run_id)

    async def on_chain_start(self, serialized, inputs, *, run_id, parent_run_id=None, **kwargs):
        if parent_run_id is None:
            thread_id = (kwargs.get("metadata") or {}).get("thread_id")
            self.started[run_id] = (time.monotonic(), thread_id)

    async def on_chain_end(self, outputs, *, run_id, parent_run_id=None, **kwargs):
        if parent_run_id is None and run_id in self.started:
            if run_id in self.paused:
                status = "awaiting_review"
            else:
                status = (outputs if isinstance(outputs, dict) else {}).get("status")
            self.end(run_id, status, None)

    async def on_chain_error(self, error, *, run_id, parent_run_id=None, **kwargs):
        if parent_run_id is None and run_id in self.started:
            self.end(run_id, "interrupted", type(error).__name__)

    def end(self, run_id: UUID, status: str | None, error: str | None) -> None:
        self.paused.discard(run_id)
        started, thread_id = self.started.pop(run_id)
        seconds = round(time.monotonic() - started, 3)
        fields = {"thread_id": thread_id, "status": status, "error": error, "seconds": seconds}
        (log.error if error else log.info)("run_end", **fields)


def configure(compiled, settings: Settings):
    """The run settings of every graph run, in the CLI and on the LangGraph server."""
    return compiled.with_config(
        recursion_limit=RECURSION_LIMIT,
        callbacks=[*tracing.callbacks(settings), RunLog()],
        metadata={"config_version": settings.version, "workflow": settings.workflow},
    )


def thread(thread_id: str, callbacks: list | None = None) -> dict:
    """The config of one run on a thread."""
    return {
        "configurable": {"thread_id": thread_id},
        "callbacks": callbacks or [],
    }


def request(text: str, case_tools: list[dict] | None = None) -> dict:
    """The graph input of a new request. `case_tools` are C0's read tool calls
    (`capstone.workflows.fixed_path`)."""
    return {"request": text, "close": False, **({"case_tools": case_tools} if case_tools else {})}


CLOSE = {"close": True}
"""The graph input that closes the session."""


async def status(graph, thread_id: str) -> dict:
    snapshot = await graph.aget_state({"configurable": {"thread_id": thread_id}})
    values = dict(snapshot.values)
    interrupts = [jsonable(i.value) for i in snapshot.interrupts]
    if interrupts:
        state = "awaiting_review"
    elif snapshot.next:
        state = "interrupted"
    else:
        state = values.get("status")
    return {"thread_id": thread_id, "status": state, "review": interrupts, "state": values}


async def run(graph, thread_id: str, input_: Any, callbacks: list | None = None) -> dict:
    """Run the graph on the thread to its end or its next pause, then give its status. The
    input is a LangGraph input: `request(...)`, `CLOSE`, `Command(resume=...)` for a review,
    or `None` to continue after a crash."""
    await graph.ainvoke(input_, thread(thread_id, callbacks))
    return await status(graph, thread_id)


async def forget_thread(graph, thread_id: str) -> dict:
    """Delete the thread's checkpoints and its session memory."""
    await graph.checkpointer.adelete_thread(thread_id)
    items = await memory.forget_thread(graph.store, thread_id)
    log.info("forget_thread", thread_id=thread_id, items=items)
    return {"thread_id": thread_id, "items": items}


@asynccontextmanager
async def open_graph(
    settings: Settings,
    models: Models | None = None,
    tools: list[BaseTool] | None = None,
    embeddings=None,
):
    """The compiled graph with the Postgres checkpointer and store, outside the LangGraph
    server: for the CLI and the tests."""
    index = store_index(settings.memory.index, embeddings, settings.inference)
    async with persistence(settings.database, index, settings.checkpoint_log) as (saver, store):
        tools = await load_tools(settings) if tools is None else tools
        log.info(
            "graph_open",
            config=settings.version,
            workflow=settings.workflow,
            servers=sorted(settings.servers),
            tools=[t.name for t in tools],
        )
        compiled = build(settings, models or default_models(settings), tools).compile(
            checkpointer=saver, store=store
        )
        try:
            yield configure(compiled, settings)
        finally:
            tracing.flush(settings)
