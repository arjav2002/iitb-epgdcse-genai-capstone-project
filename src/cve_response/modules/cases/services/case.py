from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from cve_response.modules.cases.models.case import Case
from cve_response.modules.cases.repositories.case import CaseRepository
from cve_response.modules.cases.schemas.case import CaseCreate


class CaseNotFoundError(Exception):
    pass


class CaseService:
    def __init__(self, session: AsyncSession, repository: CaseRepository) -> None:
        self.session = session
        self.repository = repository

    async def create(self, payload: CaseCreate) -> Case:
        case = Case(cve_id=payload.cve_id, input_snapshot=payload.model_dump(mode="json"))
        self.repository.add(case)
        await self.session.commit()
        await self.session.refresh(case)
        return case

    async def get(self, case_id: UUID) -> Case:
        case = await self.repository.get(case_id)
        if case is None:
            raise CaseNotFoundError(f"Case {case_id} was not found")
        return case
