import json
from datetime import UTC, datetime
from hashlib import sha256
from urllib.parse import urlsplit
from uuid import UUID

from fastmcp import Client
from fastmcp.client.auth import OAuth
from fastmcp.exceptions import FastMCPError
from mcp.types import TextContent

from capstone.core.security import DomainError, scrub
from capstone.modules.cve_intelligence.services.mcp_tools import case_scope
from capstone.modules.knowledge.services.ingestion import index_text

NOTION_MCP = "https://mcp.notion.com/mcp"


async def fetch_page(page_id: UUID) -> str:
    auth = OAuth(
        NOTION_MCP,
        client_name="Capstone Evidence Importer",
        additional_client_metadata={"token_endpoint_auth_method": "none"},
        callback_host="127.0.0.1",
        callback_timeout=90,
    )
    try:
        async with Client(NOTION_MCP, auth=auth, timeout=30, init_timeout=100) as client:
            result = await client.call_tool("notion-fetch", {"id": str(page_id)})
    except (FastMCPError, RuntimeError, TimeoutError, OSError) as error:
        raise DomainError(
            "NOTION_UNAVAILABLE", "Could not fetch the approved Notion page."
        ) from error
    try:
        body = result.structured_content
        if not body:
            content = next(block for block in result.content if isinstance(block, TextContent))
            body = json.loads(content.text)
        text = body["text"]
        source = urlsplit(body["url"])
        returned_id = source.path.rstrip("/").rsplit("/", 1)[-1].replace("-", "")[-32:]
        metadata = body.get("metadata") or {}
        identifiers = {returned_id}
        if body.get("id"):
            identifiers.add(UUID(str(body["id"])).hex)
        if (
            source.scheme != "https"
            or source.hostname not in {"app.notion.com", "notion.so", "www.notion.so"}
            and not (source.hostname or "").endswith(".notion.site")
            or page_id.hex not in identifiers
            or metadata.get("type", "page") != "page"
            or body.get("truncated")
            or not isinstance(text, str)
            or not text.strip()
            or len(text) > 24_000
        ):
            raise ValueError("Expected complete text for the approved page.")
    except (KeyError, StopIteration, TypeError, ValueError, AttributeError) as error:
        raise DomainError(
            "NOTION_RESPONSE", "Notion returned an invalid or incomplete page."
        ) from error
    return text


def notion_source(page_id: UUID) -> str:
    return f"https://www.notion.so/{page_id.hex}"


async def import_page(services, tenant: str, case_id: str, page_id: UUID) -> int:
    repository = services.repository
    async with repository.lock_case(tenant, case_id):
        case = await repository.get_case(tenant, case_id)
        if case.request.cve is None or page_id not in case.request.cve.approved_notion_pages:
            raise DomainError("ACCESS_DENIED", "Approve this exact Notion page for the case first.")
        text = scrub(await fetch_page(page_id))
        passages = await index_text(
            repository,
            services.retriever.embedder,
            tenant,
            case_scope(case_id),
            source=notion_source(page_id),
            date=datetime.now(UTC).isoformat(),
            version=sha256(text.encode()).hexdigest(),
            text=text,
        )
    return len(passages)


async def revoke_page(services, tenant: str, case_id: str, page_id: UUID) -> None:
    repository = services.repository
    async with repository.lock_case(tenant, case_id):
        case = await repository.get_case(tenant, case_id)
        if case.request.cve is None or page_id not in case.request.cve.approved_notion_pages:
            raise DomainError("NOT_FOUND", "The case has no approval for this page.")
        case.request.cve.approved_notion_pages = [
            entry for entry in case.request.cve.approved_notion_pages if entry != page_id
        ]
        await repository.revoke_source(case, case_scope(case_id), notion_source(page_id))
