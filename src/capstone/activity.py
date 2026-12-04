"""Best-effort live activity events for the UI.

The UI starts a run with `stream_mode` that includes `custom`. A node that calls `emit` adds one
event to that stream: a tool call or result, a memory fetch or store, a review request, or a
reviewer's decision. Outside a run, `emit` does nothing, so the CLI, the tests, and the eval
runner are unaffected.

The graph state stays the source of truth. These events are for the person watching the run.
"""

import json
from typing import Any

from langchain_core.messages import ToolMessage
from langgraph.config import get_stream_writer

from capstone import guardrails

LIMIT = 4000


def text(value: Any, limit: int = LIMIT) -> str:
    """A scrubbed, bounded string for the UI."""
    if isinstance(value, str):
        raw = value
    else:
        raw = guardrails.scrub_content(value)
        try:
            raw = json.dumps(raw, default=str)
        except (TypeError, ValueError):
            raw = str(raw)
    raw = guardrails.scrub(raw) if isinstance(raw, str) else str(raw)
    return raw if len(raw) <= limit else raw[:limit] + "…"


def emit(kind: str, **fields: Any) -> None:
    """Write one event to the `custom` stream. A failure must never fail a run."""
    try:
        get_stream_writer()({"type": kind, **fields})
    except Exception:  # noqa: BLE001 - activity is a view of the run, not part of it
        return


def messages(items: list[Any]) -> None:
    """Tool calls and their results from one agent run. Structured-output calls `Result`,
    `Plan`, `Critique`, `Report`, and `Handoff` are schema tools, not actions, so they are left
    out."""
    for message in items:
        for call in getattr(message, "tool_calls", None) or []:
            name = str(call.get("name") or "")
            if not name or name[:1].isupper():
                continue
            emit("tool_call", name=name, id=call.get("id"), args=call.get("args") or {})
        if isinstance(message, ToolMessage):
            name = str(message.name or "")
            if not name or name[:1].isupper():
                continue
            emit(
                "tool_result",
                name=name,
                id=message.tool_call_id,
                status=message.status or "success",
                content=text(message.content, 1200),
            )


def changes(before: dict, after: dict) -> dict[str, list]:
    """Keys added, changed, and removed between two `content` snapshots."""
    added = [key for key in after if key not in before]
    removed = [key for key in before if key not in after]
    updated = [key for key in after if key in before and after[key] != before[key]]
    return {"added": added, "updated": updated, "removed": removed}
