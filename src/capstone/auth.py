"""Bearer-token auth for the LangGraph server: the built-in run routes and our own routes.

There are two roles, each with its own token:

- `CAPSTONE_API_TOKEN`: the operator. It starts runs and reads threads. It cannot answer a review.
- `CAPSTONE_REVIEWER_TOKEN`: the reviewer (`CAPSTONE_REVIEWER_NAME`, default `reviewer`). Only it
  can resume a thread, which answers an action review or a memory review. The server writes the
  reviewer's name into the resume value, so a caller cannot approve as another person.

No caller can write a thread's state (`POST /threads/{id}/state`) or the store directly: these
routes would skip the review and the policy nodes. Run cancellation stays allowed.

Fail closed: without `CAPSTONE_API_TOKEN`, every request is refused. In `langgraph dev`,
LangGraph Studio uses its own scheme, so Studio keeps working."""

import os
import secrets

from langgraph_sdk import Auth
from langgraph_sdk.auth.types import StudioUser

auth = Auth()

OPERATOR, REVIEWER = "operator", "reviewer"


def same(sent: str, token: str) -> bool:
    return bool(token) and secrets.compare_digest(sent.encode(), token.encode())


@auth.authenticate
async def authenticate(authorization: str | None) -> Auth.types.MinimalUserDict:
    scheme, _, sent = (authorization or "").partition(" ")
    if scheme.lower() == "bearer" and os.environ.get("CAPSTONE_API_TOKEN"):
        if same(sent, os.environ["CAPSTONE_API_TOKEN"]):
            return {"identity": OPERATOR, "permissions": [OPERATOR]}
        if same(sent, os.environ.get("CAPSTONE_REVIEWER_TOKEN", "")):
            name = os.environ.get("CAPSTONE_REVIEWER_NAME") or REVIEWER
            return {"identity": name, "permissions": [REVIEWER]}
    raise Auth.exceptions.HTTPException(status_code=401, detail="invalid or missing token")


def forbidden(detail: str) -> Auth.exceptions.HTTPException:
    return Auth.exceptions.HTTPException(status_code=403, detail=detail)


def resume_of(value: dict) -> dict | None:
    """The `Command(resume=...)` of a run request, or None if the run is a new request."""
    command = (value.get("kwargs") or {}).get("command") or {}
    return command if isinstance(command, dict) and "resume" in command else None


@auth.on.threads.create_run
async def on_run(ctx: Auth.types.AuthContext, value: Auth.types.RunsCreate) -> None:
    if isinstance(ctx.user, StudioUser):
        return
    command = resume_of(value)
    if command is None:
        if OPERATOR not in ctx.permissions:
            raise forbidden("only the operator starts a run")
        return
    if REVIEWER not in ctx.permissions:
        raise forbidden("only a reviewer answers a review")
    if isinstance(command["resume"], dict):
        command["resume"]["reviewer"] = ctx.user.identity


@auth.on.threads.update
async def on_thread_update(ctx: Auth.types.AuthContext, value: Auth.types.ThreadsUpdate) -> None:
    if isinstance(ctx.user, StudioUser):
        return
    if value.get("action") not in ("interrupt", "rollback"):
        raise forbidden("thread state is written only by the graph")


@auth.on.store
async def on_store(ctx: Auth.types.AuthContext, value: dict) -> None:
    if not isinstance(ctx.user, StudioUser) and ctx.action in ("put", "delete"):
        raise forbidden("the store is written only by the graph")
