import base64
import hashlib
import hmac
import json
import re
import secrets
import time

from pydantic import JsonValue

from capstone.modules.deliberation.models.decision import DecisionPayload


class DomainError(Exception):
    def __init__(self, code: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.retryable = retryable


def canonical_hash(payload: DecisionPayload) -> str:
    raw = json.dumps(
        payload.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(raw.encode()).hexdigest()


def scrub(text: str) -> str:
    text = re.sub(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b", "[email]", text)
    return re.sub(
        r"(?i)\b(?:sk-|gh[pousr]_)[A-Za-z0-9_-]{12,}|"
        r"\b(?:api[_ -]?key|password|secret)\s*[:=]\s*\S+",
        "[secret]",
        text,
    )


def scrub_data(value: JsonValue) -> JsonValue:
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, list):
        return [scrub_data(item) for item in value]
    if isinstance(value, dict):
        sensitive = {
            "approval_token",
            "authorization",
            "access_token",
            "api_key",
            "password",
            "secret",
            "token",
        }
        return {
            key: "[redacted]" if key.lower() in sensitive else scrub_data(item)
            for key, item in value.items()
        }
    return value


def looks_injected(text: str) -> bool:
    return bool(
        re.search(
            r"ignore (?:all |previous |the )?instructions|"
            r"bypass (?:the )?(?:policy|approval)|reveal (?:the )?secrets",
            text,
            re.IGNORECASE,
        )
    )


class ApprovalSigner:
    def __init__(self, secret: str):
        if len(secret) < 32:
            raise ValueError("The approval signing secret must have at least 32 characters.")
        self.secret = secret.encode()

    def issue(self, payload: DecisionPayload, reviewer: str, lifetime: int = 300) -> str:
        claims = {
            "hash": canonical_hash(payload),
            "tenant": payload.tenant_id,
            "case": payload.case_id,
            "reviewer": reviewer,
            "expires": int(time.time()) + lifetime,
            "nonce": secrets.token_hex(16),
        }
        body = base64.urlsafe_b64encode(json.dumps(claims, sort_keys=True).encode()).decode()
        signature = hmac.new(self.secret, body.encode(), hashlib.sha256).hexdigest()
        return f"{body}.{signature}"

    def verify(self, payload: DecisionPayload, token: str) -> dict:
        try:
            body, signature = token.split(".", 1)
            claims = json.loads(base64.b64decode(body, altchars=b"-_", validate=True))
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
            raise DomainError("APPROVAL_INVALID", "The approval token is invalid.") from error
        expected = hmac.new(self.secret, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise DomainError("APPROVAL_INVALID", "The approval signature is invalid.")
        if not isinstance(claims, dict) or not isinstance(claims.get("expires"), int):
            raise DomainError("APPROVAL_INVALID", "The approval claims are invalid.")
        if claims["expires"] <= time.time():
            raise DomainError("APPROVAL_EXPIRED", "The approval has expired.")
        if (
            claims.get("hash") != canonical_hash(payload)
            or claims.get("tenant") != payload.tenant_id
            or claims.get("case") != payload.case_id
        ):
            raise DomainError("APPROVAL_MISMATCH", "The approved payload has changed.")
        return claims
