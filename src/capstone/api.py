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


def store() -> BaseStore:
    """The LangGraph server's store. The server makes it available to custom routes."""
    return get_store()


Store = Annotated[BaseStore, Depends(store)]


Name = Annotated[str, Field(min_length=1, max_length=100)]


app = FastAPI(title="capstone")


@app.get("/capstone/metrics")
async def prometheus_metrics():
    """Prometheus metrics. The same bearer token as the other routes is needed. Not `/metrics`:
    the LangGraph server keeps that path for its own `lg_api_*` metrics, without auth."""
    return Response(metrics.render(), media_type=CONTENT_TYPE_LATEST)


@app.get("/memory/{kind}")
async def listed(kind: memory.Kind, store: Store, archived: bool = False):
    """The general items. A review of new general memory is a thread interrupt: resume the
    thread with `{"decisions": [...]}`."""
    return await memory.listed(store, kind, archived)


@app.post("/playbooks/{name}/freeze")
async def freeze(name: Name, store: Store):
    try:
        return {"playbook": name, "items": await memory.freeze(store, name)}
    except ValueError as error:
        raise HTTPException(409, str(error)) from None


@app.post("/threads/{thread_id}/forget")
async def forget_thread(thread_id: Name, store: Store):
    """Delete the thread's session memory. Delete the thread itself with the LangGraph server's
    `DELETE /threads/{thread_id}`."""
    return {"thread_id": thread_id, "items": await memory.forget_thread(store, thread_id)}
