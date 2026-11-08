from datetime import UTC, datetime
from uuid import UUID, uuid4

from fastmcp import Client

from cve_response.mcp.client import LocalEvidenceClient
from cve_response.mcp.server import create_server
from cve_response.modules.cases.schemas.case import CaseRead
from cve_response.modules.cases.services.case import CaseNotFoundError


async def test_local_mcp_tools_are_discoverable_and_typed() -> None:
    case_id = uuid4()

    async def load_case(requested_id: UUID) -> CaseRead:
        if requested_id != case_id:
            raise CaseNotFoundError("Case not found")
        return CaseRead(
            id=case_id,
            cve_id="CVE-2099-0001",
            assets=[{"name": "finance-api", "product": "example-logging-core", "version": "1.0.0"}],
            created_at=datetime.now(UTC),
        )

    server = create_server(load_case)
    async with Client(server) as client:
        tools = await client.list_tools()

    names = {tool.name for tool in tools}
    evidence = LocalEvidenceClient(server)
    fixture = await evidence.lookup_cve_fixture("CVE-2099-0001")
    stored = await evidence.read_case_input(case_id)
    missing = await evidence.read_case_input(uuid4())

    assert names == {"read_case_input", "lookup_cve_fixture"}
    assert fixture.source == "synthetic_fixture"
    assert fixture.record is not None
    assert stored.case is not None and stored.case.id == case_id
    assert missing.error_code == "CASE_NOT_FOUND"
