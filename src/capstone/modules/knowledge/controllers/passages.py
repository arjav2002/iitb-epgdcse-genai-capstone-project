from fastapi import APIRouter, Depends

from capstone.core.dependencies import authenticate, get_runtime
from capstone.modules.knowledge.models.passage import IngestRequest
from capstone.modules.knowledge.services.ingestion import KnowledgeService

router = APIRouter(prefix="/api")


def get_service(runtime=Depends(get_runtime)):
    return KnowledgeService(runtime)


@router.get("/passages")
async def passages(
    tenant: str = Depends(authenticate),
    service: KnowledgeService = Depends(get_service),
):
    return await service.list(tenant)


@router.post("/ingest")
async def ingest(
    body: IngestRequest,
    tenant: str = Depends(authenticate),
    service: KnowledgeService = Depends(get_service),
):
    return await service.ingest(tenant, body)
