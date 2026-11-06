import asyncio
import hashlib
import hmac
import json
import os
import time
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest
from pydantic import Field

from capstone.config import Settings, load_settings, require_env
from capstone.runtime import create_runtime
from capstone.schemas import CaseRecord, DecisionRequest, Passage, ReviewRequest, StrictModel
from capstone.security import DomainError, looks_injected, scrub_data

RUNS = Counter("capstone_runs_total", "Workflow runs", ["status"])


class IngestRequest(StrictModel):
    root_id: str
    path: str


class LessonRequest(StrictModel):
    text: str = Field(min_length=1, max_length=2000)
    conditions: dict[str, str] = Field(min_length=1)
    source_case: str


class LessonReview(StrictModel):
    approve: bool
    reason: str = Field(min_length=1, max_length=1000)


def create_app(settings: Settings | None = None, *, memory: bool = False) -> FastAPI:
    settings = settings or load_settings()
    bearer = HTTPBearer()

    @asynccontextmanager
    async def lifespan(app):
        require_env("CAPSTONE_API_TOKEN")
        async with create_runtime(settings, memory=memory) as runtime:
            app.state.runtime = runtime
            yield

    app = FastAPI(title="Governed Deliberation Scaffold", lifespan=lifespan)

    async def authenticate(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
        if not hmac.compare_digest(credentials.credentials, require_env("CAPSTONE_API_TOKEN")):
            raise DomainError("ACCESS_DENIED", "The API token is not valid.")
        return os.environ.get("CAPSTONE_TENANT_ID", "local")

    @app.exception_handler(DomainError)
    async def domain_error(request, error):
        status = 403 if error.code == "ACCESS_DENIED" else 404 if error.code == "NOT_FOUND" else 409
        return JSONResponse(
            status_code=status, content={"error": {"code": error.code, "message": str(error)}}
        )

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/metrics")
    async def metrics(tenant: str = Depends(authenticate)):
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.get("/api/config")
    async def configuration(tenant: str = Depends(authenticate)):
        return {
            "graph": settings.graph.model_dump(),
            "roles": [
                {"name": name, **agent.model_dump()} for name, agent in settings.agents.items()
            ],
            "features": settings.features.model_dump(),
            "contracts": {name: value.model_dump() for name, value in settings.contracts.items()},
            "roots": list(settings.files.roots),
            "demo": settings.provider == "mock",
        }

    @app.get("/api/tools")
    async def tool_catalog(tenant: str = Depends(authenticate)):
        return {
            name: {
                "server": spec.server,
                "mode": spec.mode,
                "input": spec.schema.model_json_schema(),
            }
            for name, spec in app.state.runtime.tools.services.specs.items()
        }

    @app.post("/api/cases", response_model=CaseRecord)
    async def create_case(body: DecisionRequest, tenant: str = Depends(authenticate)):
        if looks_injected(body.question):
            raise DomainError("INPUT_REJECTED", "The question contains an instruction attack.")
        record = CaseRecord(
            id=str(uuid4()),
            tenant_id=tenant,
            request=DecisionRequest.model_validate(scrub_data(body.model_dump(mode="json"))),
        )
        await app.state.runtime.repository.save_case(record)
        return record

    @app.get("/api/cases")
    async def cases(tenant: str = Depends(authenticate)):
        return await app.state.runtime.repository.list_cases(tenant)

    @app.get("/api/cases/{case_id}")
    async def case(case_id: str, tenant: str = Depends(authenticate)):
        return await app.state.runtime.repository.get_case(tenant, case_id)

    @app.post("/api/cases/{case_id}/run")
    @app.post("/api/cases/{case_id}/resume")
    async def run(case_id: str, tenant: str = Depends(authenticate)):
        record = await app.state.runtime.run(tenant, case_id)
        RUNS.labels(status=record.status).inc()
        return record

    @app.post("/api/cases/{case_id}/review")
    async def review(case_id: str, body: ReviewRequest, tenant: str = Depends(authenticate)):
        return await app.state.runtime.review(tenant, case_id, body, reviewer="local-reviewer")

    @app.get("/api/cases/{case_id}/events")
    async def events(
        case_id: str,
        request: Request,
        after: int = 0,
        tenant: str = Depends(authenticate),
    ):
        await app.state.runtime.repository.get_case(tenant, case_id)

        async def stream():
            cursor = max(0, after)
            while not await request.is_disconnected():
                batch = await app.state.runtime.repository.events(tenant, case_id, cursor)
                for event in batch:
                    cursor = event.id
                    yield f"id: {event.id}\ndata: {event.model_dump_json()}\n\n"
                record = await app.state.runtime.repository.get_case(tenant, case_id)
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

    @app.get("/api/cases/{case_id}/export")
    async def export(case_id: str, tenant: str = Depends(authenticate)):
        record = await app.state.runtime.repository.get_case(tenant, case_id)
        text = (
            f"# Decision {record.id}\n\nStatus: {record.status}\n\n"
            f"Payload hash: {record.payload_hash}\n\n"
            "```json\n" + json.dumps(record.model_dump(mode="json"), indent=2) + "\n```\n"
        )
        return Response(
            text,
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="decision-{record.id}.md"'},
        )

    @app.get("/api/passages")
    async def passages(tenant: str = Depends(authenticate)):
        return await app.state.runtime.repository.list_passages(tenant)

    @app.post("/api/ingest")
    async def ingest(body: IngestRequest, tenant: str = Depends(authenticate)):
        runtime = app.state.runtime
        result = await runtime.tools.call(
            "knowledge.read_file",
            body.model_dump(),
            role="ingestion",
            tenant=tenant,
            allowlist=["knowledge.read_file"],
        )
        text = result["text"]
        chunks = []
        for index, start in enumerate(range(0, len(text), 1600)):
            chunk = text[start : start + 1600]
            embedding = await runtime.tools.services.retriever.embedder.embed(chunk)
            chunks.append(
                Passage(
                    id=hashlib.sha256(
                        f"{result['source']}:{result['version']}:{index}".encode()
                    ).hexdigest(),
                    tenant_id=tenant,
                    source=result["source"],
                    date=result["date"],
                    version=result["version"],
                    text=chunk,
                    embedding=embedding,
                    embedding_model=runtime.tools.services.retriever.embedder.model_id,
                )
            )
        await runtime.repository.put_passages(chunks)
        return {"passages": len(chunks), "source": result["source"]}

    @app.get("/api/memory")
    async def memories(tenant: str = Depends(authenticate)):
        return await app.state.runtime.memory(tenant)

    @app.delete("/api/memory/{key}")
    async def delete_memory(key: str, tenant: str = Depends(authenticate)):
        runtime = app.state.runtime
        if not settings.features.memory:
            raise DomainError("MEMORY_DISABLED", "Long-term memory is disabled.")
        found = False
        for group in ["decisions", "lessons"]:
            if await runtime.store.aget((tenant, group), key):
                await runtime.store.adelete((tenant, group), key)
                found = True
        if not found:
            raise DomainError("NOT_FOUND", "The memory entry is not available.")
        return {"deleted": key, "audit_retained": True}

    @app.post("/api/lessons")
    async def propose_lesson(body: LessonRequest, tenant: str = Depends(authenticate)):
        runtime = app.state.runtime
        if not settings.features.memory:
            raise DomainError("MEMORY_DISABLED", "Long-term memory is disabled.")
        await runtime.repository.get_case(tenant, body.source_case)
        key = str(uuid4())
        await runtime.store.aput(
            (tenant, "lessons"),
            key,
            {**body.model_dump(), "approved": False, "saved_at": time.time()},
        )
        return {"id": key, "approved": False}

    @app.post("/api/lessons/{key}/review")
    async def review_lesson(key: str, body: LessonReview, tenant: str = Depends(authenticate)):
        runtime = app.state.runtime
        if not settings.features.memory:
            raise DomainError("MEMORY_DISABLED", "Long-term memory is disabled.")
        item = await runtime.store.aget((tenant, "lessons"), key)
        if item is None:
            raise DomainError("NOT_FOUND", "The lesson is not available.")
        await runtime.store.aput(
            (tenant, "lessons"),
            key,
            {**item.value, "approved": body.approve, "reason": body.reason},
        )
        return {"id": key, "approved": body.approve}

    return app
