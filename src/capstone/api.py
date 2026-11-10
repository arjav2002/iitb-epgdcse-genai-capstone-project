from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from capstone.core.config import Settings, load_settings, require_env
from capstone.core.dependencies import authenticate
from capstone.core.runtime import create_runtime
from capstone.core.security import DomainError
from capstone.modules.deliberation.controllers.cases import router as case_router
from capstone.modules.knowledge.controllers.passages import router as knowledge_router
from capstone.modules.memory.controllers.memory import router as memory_router


def create_app(settings: Settings | None = None, *, memory: bool = False) -> FastAPI:
    settings = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app):
        require_env("CAPSTONE_API_TOKEN")
        async with create_runtime(settings, memory=memory) as runtime:
            app.state.runtime = runtime
            yield

    app = FastAPI(title="Governed Deliberation Scaffold", lifespan=lifespan)
    app.include_router(case_router)
    app.include_router(knowledge_router)
    app.include_router(memory_router)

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

    return app
