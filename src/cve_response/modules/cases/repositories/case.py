from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from cve_response.modules.cases.models.case import Case


class CaseRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    def add(self, case: Case) -> None:
        self.session.add(case)

    async def get(self, case_id: UUID) -> Case | None:
        return await self.session.get(Case, case_id)
