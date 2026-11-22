"""Routes that LangGraph does not have: list general memory, freeze a playbook, forget, metrics.

The LangGraph server mounts this app (`langgraph.json` -> `http.app`) and applies
`capstone.auth` to it. Runs, threads, streaming, reviews (`interrupt` and
`Command(resume=...)`), and resume come from the LangGraph server itself."""

from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Response
from langgraph.config import get_store
from langgraph.store.base import BaseStore
from prometheus_client import CONTENT_TYPE_LATEST
from pydantic import Field

from capstone import memory, metrics
from capstone.graph import action_namespace


def store() -> BaseStore:
    """The LangGraph server's store. The server makes it available to custom routes."""
    return get_store()


Store = Annotated[BaseStore, Depends(store)]


Name = Annotated[str, Field(min_length=1, max_length=100)]


app = FastAPI(title="capstone")
metrics.enable()


@app.get("/metrics")
async def prometheus_metrics():
    """Prometheus metrics. The same bearer token as the other routes is needed."""
    return Response(metrics.render(), media_type=CONTENT_TYPE_LATEST)


@app.get("/memory/{kind}")
async def listed(
    kind: memory.Kind, store: Store, tenant: str | None = None, archived: bool = False
):
    """The general items of one scope: the shared items, or the tenant's own. A review of new
    general memory is a thread interrupt: resume the thread with `{"decisions": [...]}`."""
    try:
        return await memory.listed(store, kind, memory.scope_of(tenant), archived)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None


@app.post("/playbooks/{name}/freeze")
async def freeze(name: Name, store: Store, tenant: str | None = None):
    try:
        return {"playbook": name, "items": await memory.freeze(store, name, tenant)}
    except ValueError as error:
        raise HTTPException(409, str(error)) from None


@app.post("/threads/{thread_id}/forget")
async def forget_thread(thread_id: Name, store: Store):
    """Delete the thread's session memory. Delete the thread itself with the LangGraph server's
    `DELETE /threads/{thread_id}`."""
    return {"thread_id": thread_id, "items": await memory.forget_thread(store, thread_id)}


@app.post("/tenants/{tenant}/forget")
async def forget_tenant(tenant: Name, store: Store):
    """Delete all of the tenant's own memory and records. Returns its threads: delete each with
    the LangGraph server's `DELETE /threads/{thread_id}`."""
    try:
        threads = await memory.tenant_threads(store, tenant)
        items = await memory.forget_tenant(store, tenant, action_namespace(tenant))
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    return {"tenant": tenant, "threads": threads, "items": items}
