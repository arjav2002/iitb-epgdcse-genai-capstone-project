import asyncio
import logging
import os
from pathlib import Path
from uuid import uuid4

import httpx
from dotenv import load_dotenv
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from capstone.core.config import load_settings, require_env
from capstone.core.runtime import services
from capstone.modules.cve_intelligence.fixtures import DEMO_CVE_ID, seed_example
from capstone.modules.cve_intelligence.services.operations import require_local_database

logger = logging.getLogger(__name__)
PORTS = (8001, 8002, 8003)


async def smoke() -> None:
    load_dotenv()
    if os.getenv("CAPSTONE_MCP_SMOKE_COMPOSE") == "true":
        password = require_env("CAPSTONE_LOCAL_DB_PASSWORD")
        os.environ["CAPSTONE_DATABASE_URL"] = (
            f"postgresql://capstone:{password}@127.0.0.1:55432/capstone"
        )
    require_local_database()
    settings = load_settings(Path("configs/cve-intelligence.toml"))
    tenant = require_env("CAPSTONE_TENANT_ID")
    async with services(settings, action=False) as service:
        case = await seed_example(service, tenant, str(uuid4()))

    headers = {"Authorization": f"Bearer {require_env('CAPSTONE_READ_TOKEN')}"}
    for port, name, arguments in (
        (8001, "lookup", {"cve_id": DEMO_CVE_ID}),
        (8002, "search", {"case_id": case.id, "query": "healthy finance replicas"}),
        (
            8003,
            "check_rollouts",
            {
                "case_id": case.id,
                "options": [o.model_dump(mode="json") for o in case.request.options],
            },
        ),
    ):
        transport = StreamableHttpTransport(f"http://127.0.0.1:{port}/mcp", headers=headers)
        async with Client(transport, timeout=15) as client:
            assert name in {tool.name for tool in await client.list_tools()}
            result = (await client.call_tool(name, arguments)).structured_content
        assert result and not result.get("error") and result["data"]
        if port == PORTS[0]:
            assert result["data"]["passages"][0]["source"] == "fixture:sample-logging-advisory"
        elif port == PORTS[1]:
            assert result["data"][0]["source"] == "fixture:finance-runbook"
        else:
            checks = result["data"]
            assert any(c["option_id"] == "rolling" and c["status"] == "pass" for c in checks)
            assert any(c["option_id"] == "offline" and c["status"] == "fail" for c in checks)
        logger.info("MCP %s returned the expected %s result.", port, name)

    async with httpx.AsyncClient(
        base_url="http://127.0.0.1:8000",
        timeout=45,
        headers={"Authorization": f"Bearer {require_env('CAPSTONE_API_TOKEN')}"},
    ) as client:
        response = await client.post(f"/api/cases/{case.id}/run")
        response.raise_for_status()
        pending = response.json()
        assert pending["status"] == "awaiting_review", pending["status"]
        assert pending["payload"]["status"] == "READY", pending["payload"]["status"]

        report = await client.get(f"/api/cases/{case.id}/export")
        report.raise_for_status()
        assert "fixture:finance-runbook" in report.text and "Rollout checks" in report.text

        response = await client.post(
            f"/api/cases/{case.id}/review",
            json={
                "action": "approve",
                "reason": "Approve only the isolated synthetic test case.",
                "payload_hash": pending["payload_hash"],
            },
        )
        response.raise_for_status()
        assert response.json()["status"] == "recorded"

    async with services(settings, action=False) as service:
        events = await service.repository.events(tenant, case.id)
        assert not any(
            event.kind == "model_call" and event.data.get("request_id") for event in events
        )
    logger.info(
        "Synthetic case passed through LangGraph, cited evidence, and recorded exact review."
    )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    asyncio.run(smoke())
