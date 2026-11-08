from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from cve_response.core.database import get_session
from cve_response.modules.cases.controllers.case import CaseController
from cve_response.modules.cases.repositories.case import CaseRepository
from cve_response.modules.cases.services.case import CaseService


def get_case_controller(session: Annotated[AsyncSession, Depends(get_session)]) -> CaseController:
    return CaseController(CaseService(session, CaseRepository(session)))
