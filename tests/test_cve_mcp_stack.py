from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastmcp import Client

from capstone.core.config import load_settings
from capstone.core.runtime import create_runtime
from capstone.core.security import DomainError
from capstone.modules.cve_intelligence.fixtures import DEMO_CASE_ID, DEMO_CVE_ID, seed_example
from capstone.modules.cve_intelligence.services.sources import official_references, red_hat_record
from capstone.modules.deliberation.models.decision import ReviewRequest
from capstone.modules.deliberation.services.cases import CaseService
from capstone.modules.knowledge.services import notion
from capstone.modules.knowledge.services.retrieval import Embedder
from capstone.modules.tools.controllers.mcp import build_server

CVE_CONFIG = Path("configs/cve-intelligence.toml")


async def test_three_demo_servers_only_discover_scoped_fixture_tools():
    expected = {
        "cve-intelligence": {"lookup", "search_advisories"},
        "application-evidence": {"read_case", "search", "get_passage"},
        "remediation-assurance": {"check_rollouts"},
    }
    for name, tools in expected.items():
        async with Client(build_server(name, demo=True)) as client:
            assert {tool.name for tool in await client.list_tools()} == tools
            if name == "cve-intelligence":
                result = await client.call_tool("lookup", {"cve_id": DEMO_CVE_ID})
                assert result.structured_content["data"]["publisher"] == "Synthetic fixture"
            elif name == "application-evidence":
                result = await client.call_tool("read_case", {"case_id": str(uuid4())})
                assert result.structured_content["error"]["code"] == "NOT_FOUND"
            else:
                result = await client.call_tool(
                    "check_rollouts",
                    {
                        "case_id": DEMO_CASE_ID,
                        "options": [
                            {
                                "id": "failed",
                                "title": "Unavailable",
                                "rollout": {"minimum_healthy_replicas": 0},
                            }
                        ],
                    },
                )
                checks = result.structured_content["data"]
                assert {check["status"] for check in checks} == {"fail", "missing_information"}


async def test_cve_graph_rechecks_edits_before_human_can_approve():
    config = load_settings(CVE_CONFIG)
    config.transport = "inprocess"
    async with create_runtime(config, memory=True) as runtime:
        example = await seed_example(runtime.tools.services, "test")
        pending = await runtime.run("test", example.id)
        assert pending.status == "awaiting_review"
        assert pending.payload.status == "READY"
        assert any(item.status == "BLOCK" for item in pending.payload.rule_results)
        _, report = await CaseService(runtime).export("test", example.id)
        assert "fixture:finance-runbook" in report

        pending.payload.options[0].rollout.rollback_plan = None
        edited = await runtime.review(
            "test",
            example.id,
            ReviewRequest(
                action="edit",
                reason="Changed the proposed rollback plan.",
                payload_hash=pending.payload_hash,
                edited_payload=pending.payload,
            ),
            reviewer="test",
        )
        assert edited.payload_hash != pending.payload_hash
        assert edited.payload.status == "NEEDS_EVIDENCE"
        for payload_hash, code in (
            (pending.payload_hash, "APPROVAL_MISMATCH"),
            (edited.payload_hash, "POLICY_BLOCK"),
        ):
            with pytest.raises(DomainError) as error:
                await runtime.review(
                    "test",
                    example.id,
                    ReviewRequest(
                        action="approve",
                        reason="Test",
                        payload_hash=payload_hash,
                    ),
                    reviewer="test",
                )
            assert error.value.code == code


async def test_notion_fetch_uses_public_oauth_and_accepts_approved_page_url(monkeypatch):
    page_id = uuid4()
    mcp = MagicMock()
    mcp.__aenter__.return_value = mcp
    mcp.call_tool = AsyncMock(
        return_value=SimpleNamespace(
            structured_content={
                "text": "Approved sample deployment evidence.",
                "url": f"https://app.notion.com/p/{page_id}",
            }
        )
    )

    def connect(url, *, auth, **options):
        assert url == notion.NOTION_MCP
        assert auth.context.client_metadata.token_endpoint_auth_method == "none"
        return mcp

    monkeypatch.setattr(notion, "Client", connect)
    assert await notion.fetch_page(page_id) == "Approved sample deployment evidence."
    mcp.call_tool.assert_awaited_once_with("notion-fetch", {"id": str(page_id)})


async def test_notion_requires_approval_before_fetch_and_revocation_hides_passage(monkeypatch):
    config = load_settings(CVE_CONFIG)
    config.transport = "inprocess"
    calls = []

    async def fetch(page_id):
        calls.append(page_id)
        return "Approved sample deployment evidence."

    monkeypatch.setattr(notion, "fetch_page", fetch)
    async with create_runtime(config, memory=True) as runtime:
        case = await seed_example(runtime.tools.services, "test")
        services = runtime.tools.services
        page_id = uuid4()
        with pytest.raises(DomainError, match="Approve this exact"):
            await notion.import_page(services, "test", case.id, page_id)
        assert not calls
        case.request.cve.approved_notion_pages = [page_id]
        await runtime.repository.save_case(case)
        assert await notion.import_page(services, "test", case.id, page_id) == 1
        passages = await runtime.repository.list_passages("test", scope=f"case:{case.id}")
        imported = next(p for p in passages if p.source == notion.notion_source(page_id))
        await notion.revoke_page(services, "test", case.id, page_id)
        with pytest.raises(DomainError, match="not available"):
            await runtime.repository.get_passage("test", imported.id, (f"case:{case.id}",))
        with pytest.raises(DomainError, match="Approve this exact"):
            await notion.import_page(services, "test", case.id, page_id)
        assert calls == [page_id]


async def test_public_source_adapters_validate_identity_scope_and_errors():
    def respond(request):
        if request.url.host == "access.redhat.com":
            if request.url.path.endswith(f"{DEMO_CVE_ID}.json"):
                return httpx.Response(200, json={"name": DEMO_CVE_ID, "details": ["Test advisory"]})
            raise httpx.ReadTimeout("Upstream timeout")
        return httpx.Response(
            200,
            json={
                "results": [
                    {"url": "https://nvd.nist.gov/vuln/detail/CVE-2099-0001", "title": "Lead"},
                    {"url": "https://nvd.nist.gov.invalid/misleading", "title": "Excluded"},
                ]
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        assert (await red_hat_record(client, DEMO_CVE_ID)).name == DEMO_CVE_ID
        leads = await official_references(client, DEMO_CVE_ID, "test-key")
        assert len(leads) == 1 and leads[0]["verified"] is False
        with pytest.raises(DomainError, match="Red Hat lookup failed"):
            await red_hat_record(client, "CVE-2099-0002")


async def test_malformed_embedding_batch_only_hits_embedding_route(monkeypatch):
    real_client = httpx.AsyncClient
    paths = []

    def respond(request):
        paths.append(request.url.path)
        return httpx.Response(
            200,
            json={
                "data": [
                    {"index": 0, "embedding": [1, 2]},
                    {"index": 1, "embedding": [1]},
                ]
            },
        )

    def client(*args, **kwargs):
        return real_client(*args, **kwargs, transport=httpx.MockTransport(respond))

    monkeypatch.setattr(httpx, "AsyncClient", client)
    config = load_settings(CVE_CONFIG).retrieval
    config.embeddings = "openai"
    embedder = Embedder(config, "test-key", "https://openrouter.ai/api/v1")
    with pytest.raises(DomainError, match="Invalid embedding response"):
        await embedder.embed_many(["first", "second"])
    assert paths == ["/api/v1/embeddings"]
