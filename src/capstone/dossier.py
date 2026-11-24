"""The case text of C0: the request, followed by the outputs of the case's read tools.

C0 is one model call with no tools. So the engine calls the case's `context` tools before the
run, outside the graph, with the same MCP tools that the agents of C1 and C2 use. LangGraph
does not see these calls: it gets only the text. Each output is one `### case:<tool>` block,
with one `path: value` line for each fact, so that a model can quote a fact exactly. The block
heading is the passage ID that a citation names.

The tools return whole records for the agents of C1 and C2. C0 gives them all to one call, so
the case text leaves out what is never a fact for any case (`compact`):
- the `{"ok": true, "data": ...}` envelope, so the lines have no `ok: true` and no `data.`;
- the `columns` of a SQL result, because each row has its column names;
- a field that repeats a key and value of the same result, for example a summary of the
  record; an item of a list is a different thing, so its fields stay;
- a long text that an earlier block shows, for example a CVE description.
"""

from __future__ import annotations

import json
import re

from langchain_core.tools import BaseTool

from capstone import policies
from capstone.logs import get_logger
from capstone.tools import is_write

HEADING = "## Case data"
BLOCK = re.compile(r"^### (case:\S+)$", re.MULTILINE)
log = get_logger("capstone.dossier")
LONG = 200
"""Characters from which a text that an earlier block shows is left out."""


def lines(value, path: str = "") -> list[str]:
    """A JSON value as one `path: value` line for each leaf, for example `data.in_kev: true`."""
    return [f"{p}: {v}" for p, v in leaves(value, path)]


def leaves(value, path: str = "") -> list[tuple[str, str]]:
    if isinstance(value, dict):
        return [leaf for k, v in value.items() for leaf in leaves(v, f"{path}.{k}" if path else k)]
    if isinstance(value, list):
        return [leaf for i, v in enumerate(value) for leaf in leaves(v, f"{path}[{i}]")]
    return [(path, value if isinstance(value, str) else json.dumps(value, default=str))]


def unwrap(value):
    """A tool result without its `ok` envelope, and a SQL result without its `columns`."""
    if isinstance(value, dict) and value.get("ok") is True and "data" in value:
        value = value["data"]
    if isinstance(value, dict) and isinstance(value.get("rows"), list) and "columns" in value:
        if all(isinstance(row, dict) for row in value["rows"]):
            value = {k: v for k, v in value.items() if k != "columns"}
    return value


def compact(value, shown: set[str]) -> str:
    """A tool result as `path: value` lines, without the repeats (see the module docstring).
    `shown` has the long texts of the earlier blocks; this adds the texts of this block."""
    kept, seen = [], set()
    for path, text_ in leaves(unwrap(value)):
        key = (re.split(r"[.\]]", path)[-1], text_)
        repeat = key in seen and not path.endswith("]") and "[" not in path
        if repeat or (len(text_) >= LONG and text_ in shown):
            continue
        seen.add(key)
        if len(text_) >= LONG:
            shown.add(text_)
        kept.append(f"{path}: {text_}")
    return "\n".join(kept)


async def case_data(tools: list[BaseTool], context: list[dict]) -> dict[str, str]:
    """Call each read tool of `context` once, with its arguments. An unknown tool or a write
    tool is not called, and gives an error block. A failed call gives an error block too."""
    by_name = {t.name: t for t in tools}
    data: dict[str, str] = {}
    shown: set[str] = set()
    for call in context:
        name, args = str(call.get("tool", "")), call.get("args") or {}
        pid, n = f"case:{name}", 2
        while pid in data:
            pid, n = f"case:{name}#{n}", n + 1
        tool = by_name.get(name)
        if tool is None or is_write(tool):
            data[pid] = "error: tool_not_permitted_for_context"
            continue
        try:
            data[pid] = compact(policies.payload(await tool.ainvoke(args)), shown)
        except Exception as error:  # noqa: BLE001 - a failed call is case data too
            log.warning("context_failed", tool=name, error=type(error).__name__)
            data[pid] = f"error: {type(error).__name__}"
    log.info("context", calls=len(data))
    return data


def text(request: str, data: dict[str, str]) -> str:
    if not data:
        return request
    blocks = "\n\n".join(f"### {pid}\n{body}" for pid, body in data.items())
    return f"{request}\n\n{HEADING}\n{blocks}"


def request_of(text_: str) -> str:
    """The request part of a case text, without its case data."""
    return text_.split(f"\n\n{HEADING}\n", 1)[0]


def passages(text_: str) -> dict[str, str]:
    """The case data blocks of a case text, by passage ID."""
    if HEADING not in text_:
        return {}
    parts = BLOCK.split(text_.split(HEADING, 1)[1])
    return {pid: body.strip("\n") for pid, body in zip(parts[1::2], parts[2::2], strict=True)}
