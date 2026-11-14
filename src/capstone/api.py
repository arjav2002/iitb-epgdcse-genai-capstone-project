"""Routes that LangGraph does not have: review lessons and freeze a playbook.

The LangGraph server mounts this app (`langgraph.json` -> `http.app`) and applies
`capstone.auth` to it. Runs, threads, streaming, reviews (`interrupt` and
`Command(resume=...)`), and resume come from the LangGraph server itself."""

from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from langgraph.config import get_store
from langgraph.store.base import BaseStore
from pydantic import BaseModel, Field

from capstone import memory


def store() -> BaseStore:
    """The LangGraph server's store. The server makes it available to custom routes."""
    return get_store()


Store = Annotated[BaseStore, Depends(store)]


class LessonReview(BaseModel):
    approve: bool
    reviewer: Annotated[str, Field(min_length=1, max_length=100)]
    reason: Annotated[str, Field(min_length=1, max_length=2000)]


app = FastAPI(title="capstone")


@app.get("/lessons")
async def lessons(store: Store, status: str | None = None):
    return await memory.listed(store, status=status)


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
async def freeze(name: str, store: Store):
    try:
        return {"playbook": name, "lessons": await memory.freeze(store, name)}
    except ValueError as error:
        raise HTTPException(409, str(error)) from None
