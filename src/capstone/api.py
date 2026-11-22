"""Routes that LangGraph does not have: review general memory, freeze a playbook, and metrics.

The LangGraph server mounts this app (`langgraph.json` -> `http.app`) and applies
`capstone.auth` to it. Runs, threads, streaming, reviews (`interrupt` and
`Command(resume=...)`), and resume come from the LangGraph server itself."""

from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Response
from langgraph.config import get_store
from langgraph.store.base import BaseStore
from prometheus_client import CONTENT_TYPE_LATEST
from pydantic import BaseModel, Field, JsonValue

from capstone import memory, metrics


def store() -> BaseStore:
    """The LangGraph server's store. The server makes it available to custom routes."""
    return get_store()


Store = Annotated[BaseStore, Depends(store)]


Name = Annotated[str, Field(min_length=1, max_length=100)]


class Review(BaseModel):
    approve: bool
    reviewer: Name
    reason: Annotated[str, Field(min_length=1, max_length=2000)]


class Edit(BaseModel):
    content: dict[str, JsonValue]
    """The new content, in the kind's schema: a `Triple`, an `Episode`, or an `AgentPrompt`."""
    editor: Name


app = FastAPI(title="capstone")
metrics.enable()


@app.get("/metrics")
async def prometheus_metrics():
    """Prometheus metrics. The same bearer token as the other routes is needed."""
    return Response(metrics.render(), media_type=CONTENT_TYPE_LATEST)


@app.get("/memory/{kind}")
async def listed(
    kind: memory.Kind, store: Store, status: str | None = None, tenant: str | None = None
):
    """All general memory of one kind, or only the shared items and the items of `tenant`."""
    return await memory.listed(store, kind, status=status, tenant=tenant or ...)


@app.put("/memory/{kind}/{key}")
async def edit(kind: memory.Kind, key: str, body: Edit, store: Store):
    """Edit a pending proposal before you approve it."""
    try:
        return await memory.edit(store, kind, key, body.content, body.editor)
    except KeyError:
        raise HTTPException(404, "unknown proposal") from None
    except memory.NotPending as error:
        raise HTTPException(409, str(error)) from None
    except ValueError as error:
        raise HTTPException(422, str(error)) from None


@app.post("/memory/{kind}/{key}/review")
async def review(kind: memory.Kind, key: str, body: Review, store: Store):
    try:
        return await memory.review(store, kind, key, body.approve, body.reviewer, body.reason)
    except KeyError:
        raise HTTPException(404, "unknown proposal") from None
    except ValueError as error:
        raise HTTPException(409, str(error)) from None


@app.delete("/memory/{kind}/{key}")
async def delete(kind: memory.Kind, key: str, store: Store):
    await memory.delete(store, kind, key)
    return {"deleted": key}


@app.post("/playbooks/{name}/freeze")
async def freeze(name: str, store: Store, tenant: str | None = None):
    try:
        return {"playbook": name, "items": await memory.freeze(store, name, tenant)}
    except ValueError as error:
        raise HTTPException(409, str(error)) from None
