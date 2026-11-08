import os
from datetime import UTC, datetime
from uuid import UUID, uuid4

from langchain_core.runnables.config import RunnableConfig

from cve_response.modules.cases.schemas.case import AssetInput, CaseRead
from cve_response.orchestration.checkpoint import postgres_checkpointer
from cve_response.orchestration.graph import CaseState, build_intake_graph


async def test_graph_checkpoint_is_saved_in_postgres() -> None:
    case_id = uuid4()

    async def load_case(requested_id: UUID) -> CaseRead:
        assert requested_id == case_id
        return CaseRead(
            id=case_id,
            cve_id="CVE-2099-0001",
            assets=[
                AssetInput(name="finance-api", product="example-logging-core", version="1.0.0")
            ],
            created_at=datetime.now(UTC),
        )

    async with postgres_checkpointer(os.environ["CVE_TEST_DATABASE_URL"]) as checkpointer:
        graph = build_intake_graph(load_case, checkpointer)
        config: RunnableConfig = {"configurable": {"thread_id": str(uuid4())}}
        result = await graph.ainvoke(CaseState(case_id=case_id), config)
        checkpoint = await checkpointer.aget_tuple(config)

    assert result["status"] == "awaiting_evidence"
    assert checkpoint is not None
