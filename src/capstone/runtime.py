"""Open the models, MCP tools, checkpointer, and store, then run or resume threads."""

import json
import time
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from typing import Any

from langchain_core.tools import BaseTool
from langgraph.store.base import BaseStore
from langgraph.types import Command

from capstone import dossier, inference, memory, metrics, tracing
from capstone.graph import Models, action_namespace, build
from capstone.logs import get_logger
from capstone.settings import Index, Inference, Settings
from capstone.tools import load_tools

log = get_logger("capstone.runtime")


def chat_model(settings: Settings, name: str):
    return inference.chat_model(
        name,
        max_tokens=settings.models.max_tokens,
        timeout=settings.models.timeout,
        max_retries=settings.models.max_retries,
        config=settings.inference,
    )


def default_models(settings: Settings) -> Models:
    guard = settings.models.guard
    return Models(
        default=chat_model(settings, settings.models.default),
        guard=chat_model(settings, guard) if guard else None,
    )


def store_index(
    index: Index | None, embeddings=None, config: Inference | None = None
) -> dict | None:
    """The store's vector index. `embeddings` replaces the model (for tests)."""
    if index is None:
        return None
    embed = embeddings or inference.DeployedEmbeddings(
        index.embedding, caller="store", config=config
    )
    return {"dims": index.dims, "embed": embed, "fields": index.fields}


@asynccontextmanager
async def persistence(database: str, index: dict | None = None):
    """Postgres for the checkpoints and the long-term store, everywhere: development, tests, and
    Docker. The URL has no password; libpq reads it from `PGPASSWORD` or the pgpass file."""
    from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
    from langgraph.store.postgres.aio import AsyncPostgresStore

    if not database.startswith(("postgres://", "postgresql://")):
        raise ValueError("database must be a postgresql:// URL")
    saver_cm = AsyncPostgresSaver.from_conn_string(database)
    store_cm = AsyncPostgresStore.from_conn_string(database, index=index)
    async with saver_cm as saver, store_cm as store:
        await saver.setup()
        await store.setup()
        yield saver, store


def jsonable(value: Any) -> Any:
    return json.loads(json.dumps(value, default=lambda o: getattr(o, "__dict__", str(o))))


@dataclass
class Engine:
    settings: Settings
    graph: Any
    store: BaseStore
    tools: list[BaseTool]

    def config(self, thread_id: str, callbacks: list | None = None) -> dict:
        return {
            "configurable": {"thread_id": thread_id},
            "recursion_limit": 60,
            "callbacks": [*tracing.callbacks(self.settings), *(callbacks or [])],
            "metadata": tracing.metadata(self.settings, thread_id),
            "run_name": "capstone",
        }

    async def stream(
        self,
        thread_id: str,
        request: str | None = None,
        decision=None,
        callbacks: list | None = None,
        tenant: str | None = None,
        close: bool = False,
        context: list[dict] | None = None,
    ):
        """Start a run, continue it after a crash (no arguments), answer a review, or close the
        session. With `context` (read tool calls, `{"tool": ..., "args": {...}}`), C0 gets the
        case text: the engine calls these tools here, outside the graph, and puts their outputs
        in the request. C1 and C2 find the case data with their own tools, so they ignore it."""
        if request is not None and context:
            if self.settings.graph == "fixed":
                request = dossier.text(request, await dossier.case_data(self.tools, context))
            else:
                log.info("context_not_used", thread_id=thread_id, graph=self.settings.graph)
        if close:
            payload: Any = {"close": True}
        elif request is not None:
            payload = {
                "request": request,
                "close": False,
                **({"tenant": tenant} if tenant else {}),
            }
        elif decision is not None:
            payload = Command(resume=decision)
        else:
            payload = None
        started = time.monotonic()
        kind = (
            "close"
            if close
            else "start"
            if request is not None
            else "review"
            if decision is not None
            else "resume"
        )
        log.info("run_start", thread_id=thread_id, kind=kind, config=self.settings.version)
        failed = None
        try:
            async for update in self.graph.astream(
                payload, self.config(thread_id, callbacks), stream_mode="updates"
            ):
                yield jsonable(update)
        except BaseException as error:
            failed = type(error).__name__
            raise
        finally:
            status = (await self.status(thread_id))["status"]
            fields = {
                "thread_id": thread_id,
                "status": status,
                "error": failed,
                "seconds": round(time.monotonic() - started, 3),
            }
            (log.error if failed else log.info)("run_end", **fields)
            tracing.flush(self.settings)

    async def run(
        self,
        thread_id: str,
        request: str | None = None,
        decision=None,
        callbacks: list | None = None,
        tenant: str | None = None,
        context: list[dict] | None = None,
    ) -> dict:
        async for _ in self.stream(
            thread_id, request, decision, callbacks, tenant, context=context
        ):
            pass
        return await self.status(thread_id)

    async def close(self, thread_id: str) -> dict:
        """Close the session: the reflect step proposes general memory from it."""
        async for _ in self.stream(thread_id, close=True):
            pass
        return await self.status(thread_id)

    async def forget_thread(self, thread_id: str) -> dict:
        """Delete the thread's checkpoints and its session memory."""
        await self.graph.checkpointer.adelete_thread(thread_id)
        items = await memory.forget_thread(self.store, thread_id)
        log.info("forget_thread", thread_id=thread_id, items=items)
        return {"thread_id": thread_id, "items": items}

    async def forget_tenant(self, tenant: str) -> dict:
        """Delete every thread of the tenant, and all of the tenant's own memory and records.
        Shared general memory stays: it holds no tenant details."""
        threads = await memory.tenant_threads(self.store, tenant)
        for thread_id in threads:
            await self.graph.checkpointer.adelete_thread(thread_id)
        items = await memory.forget_tenant(self.store, tenant, action_namespace(tenant))
        log.info("forget_tenant", threads=len(threads), items=items)
        return {"tenant": tenant, "threads": threads, "items": items}

    async def status(self, thread_id: str) -> dict:
        snapshot = await self.graph.aget_state({"configurable": {"thread_id": thread_id}})
        values = dict(snapshot.values)
        interrupts = [jsonable(i.value) for i in snapshot.interrupts]
        if interrupts:
            status = "awaiting_review"
        elif snapshot.next:
            status = "interrupted"
        else:
            status = values.get("status", "unknown")
        return {"thread_id": thread_id, "status": status, "review": interrupts, "state": values}


@asynccontextmanager
async def open_engine(
    settings: Settings,
    models: Models | None = None,
    tools: list[BaseTool] | None = None,
    embeddings=None,
) -> AsyncIterator[Engine]:
    async with AsyncExitStack() as stack:
        metrics.enable()
        saver, store = await stack.enter_async_context(
            persistence(
                settings.database,
                store_index(settings.memory.index, embeddings, settings.inference),
            )
        )
        tools = await load_tools(settings) if tools is None else tools
        log.info(
            "engine_open",
            config=settings.version,
            graph=settings.graph,
            servers=sorted(settings.servers),
            tools=[t.name for t in tools],
        )
        graph = build(settings, models or default_models(settings), tools).compile(
            checkpointer=saver, store=store
        )
        yield Engine(settings, graph, store, tools)
