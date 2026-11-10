from fastapi import APIRouter, Depends

from capstone.core.dependencies import authenticate, get_runtime
from capstone.modules.memory.models.lesson import LessonRequest, LessonReview
from capstone.modules.memory.services.memory import MemoryService

router = APIRouter(prefix="/api")


def get_service(runtime=Depends(get_runtime)):
    return MemoryService(runtime.settings, runtime.repository, runtime.store)


@router.get("/memory")
async def memories(
    tenant: str = Depends(authenticate),
    service: MemoryService = Depends(get_service),
):
    return await service.list(tenant)


@router.delete("/memory/{key}")
async def delete_memory(
    key: str,
    tenant: str = Depends(authenticate),
    service: MemoryService = Depends(get_service),
):
    return await service.delete(tenant, key)


@router.post("/lessons")
async def propose_lesson(
    body: LessonRequest,
    tenant: str = Depends(authenticate),
    service: MemoryService = Depends(get_service),
):
    return await service.propose_lesson(tenant, body)


@router.post("/lessons/{key}/review")
async def review_lesson(
    key: str,
    body: LessonReview,
    tenant: str = Depends(authenticate),
    service: MemoryService = Depends(get_service),
):
    return await service.review_lesson(tenant, key, body)
