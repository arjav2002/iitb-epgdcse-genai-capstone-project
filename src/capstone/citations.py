"""Citations that the code can check, as in Kavan's `EvidenceReferences`.

A citation is a passage ID and an exact quote. It is valid only when a tool returned that
passage in this run and the quote is a part of the passage text. A model cannot cite a passage
that it did not see, or put words into a passage that it did see.

Models often shorten a quote with an ellipsis (`...` or `…`). Each part between the ellipses
must then be exact text of the same passage, in any order.

The passage field names are in the settings (`evidence.id_keys`, `evidence.text_keys`)."""

import json
import re
from typing import Any

from langchain_core.messages import BaseMessage, ToolMessage

from capstone.settings import Evidence

DEFAULT = Evidence()
ELLIPSIS = re.compile(r"\.{3,}|…")
SPACE = re.compile(r"\s+")


def passages(value: Any, keys: Evidence = DEFAULT) -> dict[str, str]:
    """Every `{id, text}` passage inside a tool result. JSON in strings is opened too."""
    found: dict[str, str] = {}

    def walk(item: Any) -> None:
        if isinstance(item, str):
            text = item.strip()
            if text[:1] in "{[":
                try:
                    walk(json.loads(text))
                except ValueError:
                    pass
        elif isinstance(item, list | tuple):
            for part in item:
                walk(part)
        elif isinstance(item, dict) and item.get("type") == "text":
            walk(item.get("text"))  # an MCP content block, not a passage
        elif isinstance(item, dict):
            pid = next((item[k] for k in keys.id_keys if isinstance(item.get(k), str | int)), None)
            body = next((item[k] for k in keys.text_keys if isinstance(item.get(k), str)), None)
            if pid is not None and body is not None:
                found[str(pid)] = body
            for part in item.values():
                walk(part)

    walk(value)
    return found


ARTIFACT = "capstone_evidence"
"""A specialist's tool artifact holds `{ARTIFACT: {passage_id: text}}` for its tools' passages."""


def from_messages(messages: list[BaseMessage], keys: Evidence = DEFAULT) -> dict[str, str]:
    """The passages in the tool results of one agent run, including its specialists' runs."""
    found: dict[str, str] = {}
    for message in messages:
        if isinstance(message, ToolMessage):
            found |= passages(message.content, keys)
            artifact = message.artifact
            if isinstance(artifact, dict) and isinstance(artifact.get(ARTIFACT), dict):
                found |= artifact[ARTIFACT]
            else:
                found |= passages(artifact, keys)
    return found


def check(citations: list[dict], evidence: dict[str, str]) -> list[str]:
    """Violations for citations that are not in the evidence of this run."""
    violations = []
    for citation in citations:
        pid, quote = citation.get("passage_id", ""), citation.get("quote", "")
        if pid not in evidence:
            violations.append(f"citation_unknown_passage:{pid}")
        elif not quoted(quote, evidence[pid]):
            violations.append(f"citation_quote_not_in_passage:{pid}")
    return violations


def quoted(quote: str, text: str) -> bool:
    """True when each part of `quote` between ellipses is exact text of `text`, or whole lines
    of `text` in any order. A run of whitespace is one space, so a quote can join lines with a
    space."""
    lines = {SPACE.sub(" ", line).strip() for line in text.splitlines()} - {""}
    text = SPACE.sub(" ", text)
    parts = [SPACE.sub(" ", part).strip() for part in ELLIPSIS.split(quote)]
    parts = [part for part in parts if part]
    return bool(parts) and all(part in text or whole_lines(part, lines) for part in parts)


def whole_lines(quote: str, lines: set[str]) -> bool:
    """True when `quote` is lines of `lines`, joined with one space."""
    ends = {0}
    for end in range(1, len(quote) + 1):
        if end < len(quote) and quote[end] != " ":
            continue
        if any(quote[start:end] in lines for start in ends):
            ends.add(end + 1)
            if end == len(quote):
                return True
    return False


FEEDBACK = """Some citations are not valid: {violations}.
Use only passage IDs that your tools returned in this run, and copy an exact, short part of
that passage into quote. Join several exact parts with "...". If no passage supports a claim,
remove the claim or state the gap."""
