"""Bearer-token auth for the LangGraph server: the built-in run routes and our own routes.

Fail closed: without `CAPSTONE_API_TOKEN`, every request is refused. In `langgraph dev`,
LangGraph Studio uses its own scheme, so Studio keeps working."""

import os
import secrets

from langgraph_sdk import Auth

auth = Auth()


@auth.authenticate
async def authenticate(authorization: str | None) -> Auth.types.MinimalUserDict:
    token = os.environ.get("CAPSTONE_API_TOKEN", "")
    scheme, _, sent = (authorization or "").partition(" ")
    if (
        not token
        or scheme.lower() != "bearer"
        or not secrets.compare_digest(sent.encode(), token.encode())
    ):
        raise Auth.exceptions.HTTPException(status_code=401, detail="invalid or missing token")
    return {"identity": "operator"}
