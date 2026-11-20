from fastapi import APIRouter, Depends

from capstone.core.dependencies import authenticate, get_runtime
from capstone.modules.knowledge.models.passage import EvidenceText, IngestRequest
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


@router.post("/cases/{case_id}/evidence", status_code=201)
async def ingest_text(
    case_id: str,
    body: EvidenceText,
    tenant: str = Depends(authenticate),
    service: KnowledgeService = Depends(get_service),
):
    return await service.ingest_text(tenant, case_id, body)
