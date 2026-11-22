"""Routes that LangGraph does not have: review lessons, freeze a playbook, and metrics.

The LangGraph server mounts this app (`langgraph.json` -> `http.app`) and applies
`capstone.auth` to it. Runs, threads, streaming, reviews (`interrupt` and
`Command(resume=...)`), and resume come from the LangGraph server itself."""

from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Response
from langgraph.config import get_store
from langgraph.store.base import BaseStore
from prometheus_client import CONTENT_TYPE_LATEST
from pydantic import BaseModel, Field

from capstone import memory, metrics


def store() -> BaseStore:
    """The LangGraph server's store. The server makes it available to custom routes."""
    return get_store()


Store = Annotated[BaseStore, Depends(store)]


class LessonReview(BaseModel):
    approve: bool
    reviewer: Annotated[str, Field(min_length=1, max_length=100)]
    reason: Annotated[str, Field(min_length=1, max_length=2000)]


app = FastAPI(title="capstone")
metrics.enable()


@app.get("/metrics")
async def prometheus_metrics():
    """Prometheus metrics. The same bearer token as the other routes is needed."""
    return Response(metrics.render(), media_type=CONTENT_TYPE_LATEST)


@app.get("/lessons")
async def lessons(store: Store, status: str | None = None, tenant: str | None = None):
    """All lessons, or only the shared lessons and the lessons of `tenant`."""
    return await memory.listed(store, status=status, tenant=tenant or ...)


@app.post("/lessons/{key}/review")
async def review_lesson(key: str, body: LessonReview, store: Store):
    try:
        return await memory.review(store, key, body.approve, body.reviewer, body.reason)
    except KeyError:
        raise HTTPException(404, "unknown lesson") from None


@app.delete("/lessons/{key}")
async def delete_lesson(key: str, store: Store):
    await memory.delete(store, key)
    return {"deleted": key}


@app.post("/playbooks/{name}/freeze")
async def freeze(name: str, store: Store, tenant: str | None = None):
    try:
        return {"playbook": name, "lessons": await memory.freeze(store, name, tenant)}
    except ValueError as error:
        raise HTTPException(409, str(error)) from None
