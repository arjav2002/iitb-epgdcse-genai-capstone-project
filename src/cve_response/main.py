import logging
import time
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import uuid4

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from cve_response.core.config import Settings
from cve_response.modules.cases.routes.case import router as case_router
from cve_response.modules.cases.services.case import CaseNotFoundError

REQUESTS = Counter("cve_http_requests_total", "HTTP requests", ["method", "status"])
LATENCY = Histogram("cve_http_request_seconds", "HTTP request duration", ["method"])


class HealthStatus(BaseModel):
    status: str


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        engine = create_async_engine(settings.database_url, pool_pre_ping=True)
        app.state.session_factory = async_sessionmaker(engine, expire_on_commit=False)
        yield
        await engine.dispose()

    app = FastAPI(title="CVE Response Assurance Engine", lifespan=lifespan)
    app.include_router(case_router)

    @app.middleware("http")
    async def observe(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request.state.request_id = str(uuid4())
        start = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Request-Id"] = request.state.request_id
        REQUESTS.labels(request.method, str(response.status_code)).inc()
        LATENCY.labels(request.method).observe(time.perf_counter() - start)
        return response

    @app.exception_handler(CaseNotFoundError)
    async def case_not_found(request: Request, error: CaseNotFoundError) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": "CASE_NOT_FOUND",
                    "message": str(error),
                    "request_id": request.state.request_id,
                }
            },
        )

    @app.get("/healthz", response_model=HealthStatus, tags=["Health"])
    async def healthz() -> HealthStatus:
        return HealthStatus(status="ok")

    @app.get("/readyz", response_model=HealthStatus, tags=["Health"])
    async def readyz(request: Request) -> HealthStatus:
        async with request.app.state.session_factory() as session:
            await session.execute(text("SELECT 1"))
        return HealthStatus(status="ready")

    @app.get("/metrics", tags=["Health"])
    async def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return app


def serve() -> None:
    logging.basicConfig(level=logging.INFO)
    settings = Settings()
    uvicorn.run(create_app(settings), host=settings.api_host, port=8000)
