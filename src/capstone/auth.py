"""Bearer-token auth for the LangGraph server: the built-in run routes and our own routes.

Fail closed: without `CAPSTONE_API_TOKEN`, every request is refused. In `langgraph dev`,
LangGraph Studio uses its own scheme, so Studio keeps working."""

import os
import secrets

from langgraph_sdk import Auth

from capstone import logs

auth = Auth()
log = logs.get_logger("capstone.auth")


@auth.authenticate
async def authenticate(authorization: str | None) -> Auth.types.MinimalUserDict:
    token = os.environ.get("CAPSTONE_API_TOKEN", "")
    scheme, _, sent = (authorization or "").partition(" ")
    if (
        not token
        or scheme.lower() != "bearer"
        or not secrets.compare_digest(sent.encode(), token.encode())
    ):
        log.warning("auth_failed", token_configured=bool(token), token_sent=bool(sent))
        raise Auth.exceptions.HTTPException(status_code=401, detail="invalid or missing token")
    return {"identity": "operator"}
