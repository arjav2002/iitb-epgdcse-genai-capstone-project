import asyncio

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response, StreamingResponse

from capstone.core.dependencies import authenticate, get_runtime
from capstone.modules.deliberation.models.decision import CaseRecord, DecisionRequest, ReviewRequest
from capstone.modules.deliberation.services.cases import CaseService

router = APIRouter(prefix="/api/cases")


def get_service(runtime=Depends(get_runtime)):
    return CaseService(runtime)


@router.post("", response_model=CaseRecord)
async def create_case(
    body: DecisionRequest,
    tenant: str = Depends(authenticate),
    service: CaseService = Depends(get_service),
):
    return await service.create(tenant, body)


@router.get("")
async def cases(tenant: str = Depends(authenticate), service: CaseService = Depends(get_service)):
    return await service.list(tenant)


@router.get("/{case_id}")
async def case(
    case_id: str,
    tenant: str = Depends(authenticate),
    service: CaseService = Depends(get_service),
):
    return await service.get(tenant, case_id)


@router.post("/{case_id}/run")
@router.post("/{case_id}/resume")
async def run(
    case_id: str,
    tenant: str = Depends(authenticate),
    service: CaseService = Depends(get_service),
):
    return await service.run(tenant, case_id)


@router.post("/{case_id}/review")
async def review(
    case_id: str,
    body: ReviewRequest,
    tenant: str = Depends(authenticate),
    service: CaseService = Depends(get_service),
):
    return await service.review(tenant, case_id, body)


@router.get("/{case_id}/events")
async def events(
    case_id: str,
    request: Request,
    after: int = 0,
    tenant: str = Depends(authenticate),
    service: CaseService = Depends(get_service),
):
    await service.get(tenant, case_id)

    async def stream():
        cursor = max(0, after)
        while not await request.is_disconnected():
            batch = await service.events(tenant, case_id, cursor)
            for event in batch:
                cursor = event.id
                yield f"id: {event.id}\ndata: {event.model_dump_json()}\n\n"
            record = await service.get(tenant, case_id)
            if not batch and record.status in {
                "awaiting_review",
                "recorded",
                "rejected",
                "failed",
                "simulation_complete",
            }:
                break
            yield ": keepalive\n\n"
            await asyncio.sleep(0.5)

    return StreamingResponse(stream(), media_type="text/event-stream")


@router.get("/{case_id}/export")
async def export(
    case_id: str,
    tenant: str = Depends(authenticate),
    service: CaseService = Depends(get_service),
):
    record_id, text = await service.export(tenant, case_id)
    return Response(
        text,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="decision-{record_id}.md"'},
    )
