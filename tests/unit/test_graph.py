from datetime import UTC, datetime
from uuid import UUID, uuid4

from cve_response.modules.cases.schemas.case import CaseRead
from cve_response.orchestration.graph import CaseState, build_intake_graph


async def test_intake_graph_stops_awaiting_evidence() -> None:
    case_id = uuid4()

    async def load_case(requested_id: UUID) -> CaseRead:
        assert requested_id == case_id
        return CaseRead(
            id=case_id,
            cve_id="CVE-2099-0001",
            assets=[{"name": "finance-api", "product": "example-logging-core", "version": "1.0.0"}],
            created_at=datetime.now(UTC),
        )

    graph = build_intake_graph(load_case)
    result = await graph.ainvoke(CaseState(case_id=case_id))

    assert result["status"] == "awaiting_evidence"
    assert result["cve_id"] == "CVE-2099-0001"
