import json
from uuid import uuid4

from prometheus_client import Counter

from capstone.core.security import DomainError, looks_injected, scrub_data
from capstone.modules.deliberation.models.decision import CaseRecord, DecisionRequest, ReviewRequest

RUNS = Counter("capstone_runs_total", "Workflow runs", ["status"])


class CaseService:
    def __init__(self, runtime):
        self.runtime = runtime

    async def create(self, tenant: str, body: DecisionRequest):
        if looks_injected(body.question):
            raise DomainError("INPUT_REJECTED", "The question contains an instruction attack.")
        record = CaseRecord(
            id=str(uuid4()),
            tenant_id=tenant,
            request=DecisionRequest.model_validate(scrub_data(body.model_dump(mode="json"))),
        )
        await self.runtime.repository.save_case(record)
        return record

    async def list(self, tenant: str):
        return await self.runtime.repository.list_cases(tenant)

    async def get(self, tenant: str, case_id: str):
        return await self.runtime.repository.get_case(tenant, case_id)

    async def run(self, tenant: str, case_id: str):
        record = await self.runtime.run(tenant, case_id)
        RUNS.labels(status=record.status).inc()
        return record

    async def review(self, tenant: str, case_id: str, body: ReviewRequest):
        return await self.runtime.review(tenant, case_id, body, reviewer="local-reviewer")

    async def events(self, tenant: str, case_id: str, after: int):
        return await self.runtime.repository.events(tenant, case_id, after)

    async def export(self, tenant: str, case_id: str):
        record = await self.get(tenant, case_id)
        text = (
            f"# Decision {record.id}\n\nStatus: {record.status}\n\n"
            f"Payload hash: {record.payload_hash}\n\n"
            "```json\n" + json.dumps(record.model_dump(mode="json"), indent=2) + "\n```\n"
        )
        return record.id, text
