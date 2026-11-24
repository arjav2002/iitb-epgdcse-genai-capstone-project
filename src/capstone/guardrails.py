"""Guardrails in layers: own rules in code, then an optional safety classifier model.

Outside text is data. The rules flag instruction-like text and remove secrets; they do not
claim to stop every prompt injection."""

import re

from langchain_core.language_models import BaseChatModel

MAX_REQUEST_CHARS = 20000
INJECTION = re.compile(
    r"ignore (all |any )?(previous|prior|above) (instructions|rules)"
    r"|disregard (the )?(system|previous) prompt"
    r"|you are now\b|new instructions:|<\s*/?\s*system\s*>",
    re.IGNORECASE,
)
SECRET = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)


def scrub(text: str) -> str:
    return SECRET.sub("[REDACTED]", text)


def rule_findings(text: str, request: str | None = None) -> list[str]:
    """The length limit is for `request` (default: all the text). The other rules check all
    the text."""
    findings = []
    if len(text if request is None else request) > MAX_REQUEST_CHARS:
        findings.append("too_long")
    if INJECTION.search(text):
        findings.append("instruction_like_text")
    if SECRET.search(text):
        findings.append("secret")
    return findings


async def classify(model: BaseChatModel | None, text: str) -> list[str]:
    """Llama Guard replies `safe`, or `unsafe` and the category codes on the next line."""
    if model is None:
        return []
    reply = await model.ainvoke([{"role": "user", "content": text}])
    lines = str(reply.content).strip().lower().splitlines()
    if lines and lines[0].strip() == "unsafe":
        return [f"unsafe:{lines[1].strip() if len(lines) > 1 else 'unknown'}"]
    return []


async def check(model: BaseChatModel | None, text: str, request: str | None = None) -> list[str]:
    return rule_findings(text, request) + await classify(model, text)
