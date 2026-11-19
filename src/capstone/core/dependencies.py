import hmac
import os

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from capstone.core.config import require_env
from capstone.core.security import DomainError

bearer = HTTPBearer()


async def authenticate(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not hmac.compare_digest(credentials.credentials, require_env("CAPSTONE_API_TOKEN")):
        raise DomainError("ACCESS_DENIED", "The API token is not valid.")
    return os.environ.get("CAPSTONE_TENANT_ID", "local")


def get_runtime(request: Request):
    return request.app.state.runtime
