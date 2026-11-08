from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends

from cve_response.modules.cases.controllers.case import CaseController
from cve_response.modules.cases.dependencies import get_case_controller
from cve_response.modules.cases.schemas.case import CaseCreate, CaseRead

router = APIRouter(prefix="/api/v1/cases", tags=["CVE cases"])


@router.post("", response_model=CaseRead, status_code=201)
async def create_case(
    payload: CaseCreate,
    controller: Annotated[CaseController, Depends(get_case_controller)],
) -> CaseRead:
    return await controller.create(payload)


@router.get("/{case_id}", response_model=CaseRead)
async def get_case(
    case_id: UUID,
    controller: Annotated[CaseController, Depends(get_case_controller)],
) -> CaseRead:
    return await controller.get(case_id)
