import os
from contextlib import AsyncExitStack, asynccontextmanager

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.store.memory import InMemoryStore
from langgraph.store.postgres.aio import AsyncPostgresStore

from capstone.core.config import Settings, require_env
from capstone.core.repositories import MemoryRepository, PostgresRepository, create_pool
from capstone.core.security import ApprovalSigner
from capstone.modules.deliberation.services.providers import MockProvider, OpenAIProvider
from capstone.modules.deliberation.services.workflow import Workflow
from capstone.modules.knowledge.services.retrieval import Embedder, Retriever
from capstone.modules.tools.clients.mcp import MCPTransport
from capstone.modules.tools.services.tools import ToolRouter, ToolServices


@asynccontextmanager
async def services(
    settings: Settings,
    *,
    memory: bool = False,
    action: bool = True,
    records: bool = False,
):
    async with AsyncExitStack() as stack:
        if memory:
            repository = MemoryRepository()
        else:
            url = (
                os.environ.get("CAPSTONE_RECORDS_DATABASE_URL") if records else None
            ) or require_env("CAPSTONE_DATABASE_URL")
            pool = await stack.enter_async_context(create_pool(url))
            await pool.wait(timeout=15)
            repository = PostgresRepository(pool)
        embedder = Embedder(
            settings.retrieval,
            os.environ.get("CAPSTONE_MODEL_KEY", ""),
            os.environ.get("CAPSTONE_MODEL_URL", "https://openrouter.ai/api/v1"),
        )
        retriever = Retriever(repository, settings.retrieval, embedder)
        signer = ApprovalSigner(require_env("CAPSTONE_APPROVAL_SECRET")) if action else None
        yield ToolServices(settings, repository, retriever, signer)


@asynccontextmanager
async def create_runtime(settings: Settings, *, memory: bool = False):
    async with AsyncExitStack() as stack:
        tool_services = await stack.enter_async_context(services(settings, memory=memory))
        if memory:
            checkpointer = InMemorySaver()
            store = InMemoryStore() if settings.features.memory else None
        else:
            url = require_env("CAPSTONE_DATABASE_URL")
            checkpointer = await stack.enter_async_context(AsyncPostgresSaver.from_conn_string(url))
            await checkpointer.setup()
            store = None
            if settings.features.memory:
                store = await stack.enter_async_context(AsyncPostgresStore.from_conn_string(url))
                await store.setup()
        transport = None if settings.transport == "inprocess" else MCPTransport(settings.transport)
        router = ToolRouter(settings, tool_services, transport)
        provider = (
            MockProvider()
            if settings.provider == "mock"
            else OpenAIProvider(
                os.environ.get("CAPSTONE_MODEL_KEY", ""),
                os.environ.get("CAPSTONE_MODEL_URL", "https://openrouter.ai/api/v1"),
                settings.request_timeout,
            )
        )
        yield Workflow(
            settings,
            tool_services.repository,
            router,
            provider,
            checkpointer,
            store,
            tool_services.signer,
        )
