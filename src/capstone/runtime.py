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

from capstone import inference, memory, metrics, tracing
from capstone.graph import Models, build
from capstone.logs import get_logger
from capstone.settings import Settings
from capstone.tools import load_tools

log = get_logger("capstone.runtime")


def chat_model(settings: Settings, name: str):
    return inference.chat_model(
        name, max_tokens=settings.models.max_tokens, timeout=settings.models.timeout
    )


def default_models(settings: Settings) -> Models:
    guard = settings.models.guard
    return Models(
        default=chat_model(settings, settings.models.default),
        guard=chat_model(settings, guard) if guard else None,
    )


@asynccontextmanager
async def persistence(database: str):
    """SQLite for development and tests; Postgres in Docker."""
    if database.startswith(("postgres://", "postgresql://")):
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
        from langgraph.store.postgres.aio import AsyncPostgresStore

        saver_cm = AsyncPostgresSaver.from_conn_string(database)
        store_cm = AsyncPostgresStore.from_conn_string(database)
    else:
        from pathlib import Path

        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
        from langgraph.store.sqlite.aio import AsyncSqliteStore

        if database != ":memory:":
            Path(database).parent.mkdir(parents=True, exist_ok=True)
        saver_cm = AsyncSqliteSaver.from_conn_string(database)
        store_cm = AsyncSqliteStore.from_conn_string(database)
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

    def config(
        self, thread_id: str, callbacks: list | None = None, user_id: str | None = None
    ) -> dict:
        """`user_id` is always set, because the LangMem namespace template needs it."""
        return {
            "configurable": {"thread_id": thread_id, "user_id": user_id or memory.ANONYMOUS},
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
        user_id: str | None = None,
        close: bool = False,
    ):
        """Start a run, continue it after a crash (no arguments), answer a review, or close the
        session. A thread keeps the user of its first request."""
        saved = (await self.status(thread_id))["state"]
        user_id = saved.get("user_id") or user_id or memory.ANONYMOUS
        if close:
            payload: Any = {"close": True}
        elif request is not None:
            payload = {
                "request": request,
                "close": False,
                "user_id": user_id,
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
                payload, self.config(thread_id, callbacks, user_id), stream_mode="updates"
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
        user_id: str | None = None,
    ) -> dict:
        async for _ in self.stream(thread_id, request, decision, callbacks, tenant, user_id):
            pass
        return await self.status(thread_id)

    async def close(self, thread_id: str) -> dict:
        """Close the session: the reflect step proposes general lessons from it."""
        async for _ in self.stream(thread_id, close=True):
            pass
        return await self.status(thread_id)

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
) -> AsyncIterator[Engine]:
    async with AsyncExitStack() as stack:
        metrics.enable()
        saver, store = await stack.enter_async_context(persistence(settings.database))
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
