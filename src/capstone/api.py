"""FastAPI: start runs with a stream of graph updates, review actions, and manage lessons."""

import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse

from capstone import logs, memory
from capstone.runtime import Engine, open_engine
from capstone.settings import load_settings

bearer = HTTPBearer(auto_error=False)
log = logs.get_logger("capstone.api")


def authorize(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    """Fail closed: without `CAPSTONE_API_TOKEN`, every protected route refuses."""
    token = os.environ.get("CAPSTONE_API_TOKEN", "")
    if (
        not token
        or credentials is None
        or not secrets.compare_digest(credentials.credentials, token)
    ):
        log.warning("auth_failed", token_configured=bool(token), token_sent=credentials is not None)
        raise HTTPException(401, "invalid or missing bearer token")


class RunRequest(BaseModel):
    request: Annotated[str, Field(min_length=1, max_length=20000)]
    thread_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")] | None = None


class ReviewDecision(BaseModel):
    decision: Literal["approve", "edit", "reject"]
    payload_sha256: str = ""
    payload: dict[str, Any] | None = None
    reviewer: Annotated[str, Field(min_length=1, max_length=100)]
    reason: str = ""


class LessonReview(BaseModel):
    approve: bool
    reviewer: Annotated[str, Field(min_length=1, max_length=100)]
    reason: Annotated[str, Field(min_length=1, max_length=2000)]


def create_app(engine_factory=None) -> FastAPI:
    """`engine_factory` is an async context manager that yields an Engine (tests pass a fake)."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        logs.configure(os.environ.get("CAPSTONE_LOG_LEVEL", "INFO"))
        factory = engine_factory or (
            lambda: open_engine(
                load_settings(
                    os.environ.get("CAPSTONE_CONFIG", "configs/base.toml"),
                    os.environ.get("CAPSTONE_EXPERIMENT", ""),
                )
            )
        )
        async with factory() as engine:
            app.state.engine = engine
            yield

    app = FastAPI(title="capstone", lifespan=lifespan)
    protected = [Depends(authorize)]

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        started = time.monotonic()
        response = await call_next(request)
        log.info(
            "http_request",
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            seconds=round(time.monotonic() - started, 3),
        )
        return response

    def engine_of(request: Request) -> Engine:
        return request.app.state.engine

    async def existing(engine: Engine, thread_id: str) -> dict:
        status = await engine.status(thread_id)
        if not status["state"]:
            raise HTTPException(404, "unknown thread")
        return status

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/runs", dependencies=protected)
    async def start(body: RunRequest, request: Request):
        engine, thread_id = engine_of(request), body.thread_id or uuid4().hex
        if body.thread_id and (await engine.status(thread_id))["state"]:
            raise HTTPException(409, "thread already exists")

        async def events():
            yield {"event": "thread", "data": json.dumps({"thread_id": thread_id})}
            async for update in engine.stream(thread_id, body.request):
                yield {"event": "update", "data": json.dumps(update)}
            status = await engine.status(thread_id)
            yield {"event": "status", "data": json.dumps(status, default=str)}

        return EventSourceResponse(events())

    @app.get("/runs/{thread_id}", dependencies=protected)
    async def get_run(thread_id: str, request: Request):
        return await existing(engine_of(request), thread_id)

    @app.post("/runs/{thread_id}/review", dependencies=protected)
    async def review(thread_id: str, body: ReviewDecision, request: Request):
        engine = engine_of(request)
        if (await existing(engine, thread_id))["status"] != "awaiting_review":
            raise HTTPException(409, "the run is not waiting for a review")
        return await engine.run(thread_id, decision=body.model_dump())

    @app.post("/runs/{thread_id}/resume", dependencies=protected)
    async def resume(thread_id: str, request: Request):
        """Continue a run that stopped mid-way, from its last checkpoint."""
        engine = engine_of(request)
        if (await existing(engine, thread_id))["status"] != "interrupted":
            raise HTTPException(409, "the run did not stop mid-way")
        return await engine.run(thread_id)

    @app.get("/lessons", dependencies=protected)
    async def lessons(request: Request, status: str | None = None):
        return await memory.listed(engine_of(request).store, status=status)

    @app.post("/lessons/{key}/review", dependencies=protected)
    async def review_lesson(key: str, body: LessonReview, request: Request):
        try:
            return await memory.review(
                engine_of(request).store, key, body.approve, body.reviewer, body.reason
            )
        except KeyError:
            raise HTTPException(404, "unknown lesson") from None

    @app.delete("/lessons/{key}", dependencies=protected)
    async def delete_lesson(key: str, request: Request):
        await memory.delete(engine_of(request).store, key)
        return {"deleted": key}

    @app.post("/playbooks/{name}/freeze", dependencies=protected)
    async def freeze(name: str, request: Request):
        try:
            return {
                "playbook": name,
                "lessons": await memory.freeze(engine_of(request).store, name),
            }
        except ValueError as error:
            raise HTTPException(409, str(error)) from None

    return app


def app() -> FastAPI:
    return create_app()
