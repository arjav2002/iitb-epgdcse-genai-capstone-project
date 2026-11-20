import logging
import os
from argparse import Namespace
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

from capstone.core.config import load_settings, require_env
from capstone.core.model_settings import ModelSettings
from capstone.core.runtime import create_runtime, services
from capstone.core.security import DomainError
from capstone.modules.cve_intelligence.fixtures import seed_example
from capstone.modules.deliberation.services.providers import ChatBudget
from capstone.modules.knowledge.services.ingestion import index_text
from capstone.modules.knowledge.services.notion import import_page, revoke_page

logger = logging.getLogger(__name__)
CVE_CONFIG = Path("configs/cve-intelligence.toml")


def require_local_database() -> None:
    host = urlsplit(require_env("CAPSTONE_DATABASE_URL")).hostname
    if host not in {"127.0.0.1", "localhost", "::1", "postgres"}:
        raise DomainError("LOCAL_DATABASE_REQUIRED", "Use the local Compose PostgreSQL database.")


async def embedding_smoke(settings) -> None:
    model = ModelSettings.from_env()
    if model.embedding_mode != "openrouter" or not model.api_key.get_secret_value():
        raise DomainError(
            "EMBEDDINGS_NOT_CONFIGURED", "Select live embeddings and configure the key."
        )
    tenant = f"embedding-smoke-{uuid4()}"
    scope = "case:embedding-smoke"
    async with services(settings, action=False) as service:
        repository = service.repository
        embedder = service.retriever.embedder
        passages = await index_text(
            repository,
            embedder,
            tenant,
            scope,
            source="fixture:embedding-smoke",
            date="2099-01-01",
            version="1",
            text=(
                "The finance service needs two healthy replicas during a rolling patch.".ljust(1600)
                + "The office kitchen has three water dispensers and a coffee machine."
            ),
        )
        result = await service.retriever.search_scoped(
            tenant,
            scope,
            "minimum healthy replicas during a rolling patch",
            1,
        )
        if not result or result[0].id != passages[0].id or embedder.request_count != 2:
            raise DomainError("EMBEDDING_SMOKE_FAILED", "The expected passage did not resolve.")
        citation = await repository.get_passage(tenant, result[0].id, (scope,))
        logger.info(
            "Embedding smoke passed model=%s dimensions=%s requests=%s citation=%s "
            "usage=%s chat_requests=0",
            embedder.model_id,
            citation.embedding_dimensions,
            embedder.request_count,
            citation.id,
            embedder.usage,
        )


async def approved_chat_smoke(approved: bool) -> None:
    model = ModelSettings.from_env()
    if not approved or not model.chat_enabled or not model.api_key.get_secret_value():
        raise DomainError(
            "LIVE_CHAT_DISABLED", "The live smoke needs the approval flag and chat enabled."
        )
    if model.embedding_mode != "hash":
        raise DomainError("HASH_REQUIRED", "Use hash embeddings in the bounded chat smoke.")
    async with httpx.AsyncClient(timeout=model.timeout_seconds) as client:
        try:
            response = await client.get("https://openrouter.ai/api/v1/models")
            response.raise_for_status()
            row = next(row for row in response.json()["data"] if row["id"] == model.chat_model)
            rates = [Decimal(row["pricing"][key]) for key in ("prompt", "completion")]
            if any(not price.is_finite() or price < 0 for price in rates):
                raise ValueError("Invalid pricing")
        except (
            httpx.HTTPError,
            KeyError,
            TypeError,
            ValueError,
            StopIteration,
            InvalidOperation,
        ) as error:
            raise DomainError(
                "CHAT_PRICE_UNAVAILABLE", "Current model pricing could not be verified."
            ) from error
    estimate = 8 * (rates[0] * 24_000 + rates[1] * model.max_tokens)
    if estimate > Decimal("0.10"):
        raise DomainError("CHAT_BUDGET_EXHAUSTED", "The preflight estimate exceeds $0.10.")
    config = load_settings(CVE_CONFIG)
    config.provider = "openai"
    config.transport = "inprocess"
    config.context_chars = 12_000
    config.max_rounds = 0
    config.agent_turns = 1
    config.reasoning_enabled = False
    for role in config.agents.values():
        role.model = model.chat_model
        role.max_output_tokens = model.max_tokens
        role.temperature = model.temperature
        role.tools = []
    budget = ChatBudget(*rates)
    os.environ.setdefault("CAPSTONE_APPROVAL_SECRET", uuid4().hex)
    async with create_runtime(config, memory=True, chat_budget=budget) as runtime:
        # The dedicated probe validates the same output contract as the graph.
        await runtime.provider.turn("critic", config, {"evidence": [], "allowed_tools": {}})
        case = await seed_example(runtime.tools.services, "chat-smoke")
        result = await runtime.run(case.tenant_id, case.id)
    if result.status != "awaiting_review":
        raise DomainError("CHAT_SMOKE_FAILED", f"The workflow stopped at {result.status}.")
    logger.info(
        "Chat smoke reached review model=%s requests=%s reserved_usd=%s",
        model.chat_model,
        8 - budget.remaining,
        budget.estimated_spend,
    )


async def operate(args: Namespace) -> None:
    if args.command == "cve-chat-smoke":
        await approved_chat_smoke(args.approved)
        return
    require_local_database()
    settings = load_settings(CVE_CONFIG)
    tenant = os.getenv("CAPSTONE_TENANT_ID", "local")
    if args.command == "embedding-smoke":
        await embedding_smoke(settings)
        return
    async with services(settings, action=False) as service:
        if args.command == "cve-seed":
            case = await seed_example(service, tenant, str(uuid4()))
            logger.info("Demo CVE=%s case_id=%s", case.request.cve.cve_id, case.id)
        elif args.command == "notion-import":
            count = await import_page(service, tenant, args.case_id, args.page_id)
            logger.info("Indexed %s approved Notion passages.", count)
        elif args.command == "notion-revoke":
            await revoke_page(service, tenant, args.case_id, args.page_id)
            logger.info("Revoked Notion evidence for the case.")
