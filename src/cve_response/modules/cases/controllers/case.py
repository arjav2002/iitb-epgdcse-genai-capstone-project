from uuid import UUID

from cve_response.modules.cases.models.case import Case
from cve_response.modules.cases.schemas.case import CaseCreate, CaseRead
from cve_response.modules.cases.services.case import CaseService


def to_case_read(case: Case) -> CaseRead:
    return CaseRead.model_validate(
        {**case.input_snapshot, "id": case.id, "created_at": case.created_at}
    )


class CaseController:
    def __init__(self, service: CaseService) -> None:
        self.service = service

    async def create(self, payload: CaseCreate) -> CaseRead:
        return to_case_read(await self.service.create(payload))

    async def get(self, case_id: UUID) -> CaseRead:
        return to_case_read(await self.service.get(case_id))
