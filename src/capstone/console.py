"""Render a thread's transcript from its LangGraph checkpoints, verbatim.

LangGraph keeps the checkpoints of the graph and of each agent run (a subgraph with its own
`checkpoint_ns`). The transcript goes through all of them in time order. It shows each new
message once (the user input, the thinking, the replies, the tool calls and results), and the
review requests, the reviewer's answers, and the errors. The system prompt is not in the
checkpoints, so it is not shown.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Iterator
from typing import Any

from langchain_core.messages import BaseMessage

# ANSI styles for the headings. A block's style comes from the first words of its title.
STYLES = {
    "=====": "1;97;44",  # graph: bold white on blue
    "-----": "1;36",  # agent run: bold cyan
    "user": "1;32",
    "input to": "1;32",
    "thinking": "2;35",
    "ai": "1;96",
    "tool call": "1;33",
    "invalid tool call": "1;31",
    "tool result": "34",
    "review request": "1;95",
    "reviewer answer": "1;95",
    "error": "1;97;41",
}
HEADING = re.compile(r"^(=====|-----|---) (.*?)(?: (?:=====|-----|---))?$")
WRITES = {"__interrupt__": "review request", "__resume__": "reviewer answer", "__error__": "error"}


def text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(getattr(value, "model_dump", lambda: value)(), indent=2, default=str)


def block(title: str, body: Any = "") -> str:
    return f"--- {title} ---\n{text(body)}\n" if body not in ("", None) else f"--- {title} ---\n"


def thinking(message: BaseMessage) -> str:
    """The reasoning text of a reply. Providers put it in a field or in content blocks."""
    parts = [message.additional_kwargs.get("reasoning_content") or ""]
    if isinstance(message.content, list):
        parts += [
            b.get("reasoning") or b.get("thinking") or ""
            for b in message.content
            if isinstance(b, dict) and b.get("type") in ("reasoning", "thinking")
        ]
    return "\n".join(p for p in parts if p)


def body(message: BaseMessage) -> str:
    if isinstance(message.content, str):
        return message.content
    return "".join(
        b if isinstance(b, str) else b.get("text", "")
        for b in message.content
        if isinstance(b, str) or b.get("type") == "text"
    )


def render_message(message: BaseMessage, user: str = "user") -> Iterator[str]:
    if message.type == "human":
        yield block(user, body(message))
    elif message.type == "tool":
        status = "" if getattr(message, "status", "success") == "success" else " (error)"
        yield block(f"tool result: {message.name}{status}", body(message))
    elif message.type == "ai":
        if reasoning := thinking(message):
            yield block("thinking", reasoning)
        if content := body(message):
            yield block("ai", content)
        for call in message.tool_calls:
            yield block(f"tool call: {call['name']}", call["args"])
        for call in getattr(message, "invalid_tool_calls", None) or []:
            yield block(f"invalid tool call: {call.get('name')}", call)
        if not (reasoning or content or message.tool_calls):
            yield block("ai (empty reply)", message.response_metadata)
    else:
        yield block(message.type, body(message))


async def render(graph, thread_id: str) -> list[str]:
    """The transcript of one thread, as text blocks, oldest first."""
    config = {"configurable": {"thread_id": thread_id}}
    checkpoints = [t async for t in graph.checkpointer.alist(config)]
    checkpoints.sort(key=lambda t: t.checkpoint["ts"])
    out, shown, where = [], set(), None
    for t in checkpoints:
        ns = t.config["configurable"]["checkpoint_ns"]
        for message in t.checkpoint["channel_values"].get("messages", []):
            # An agent gets the request again as a new message, so match a human message by text.
            human = message.type == "human" or not message.id
            key = json.dumps(message.content, default=str) if human else message.id
            if key in shown:
                continue
            shown.add(key)
            if ns != where:
                out.append(f"\n----- agent {ns} -----\n" if ns else "\n===== graph =====\n")
                where = ns
            out.extend(render_message(message, user="input to agent" if ns else "user"))
        writes = [w for w in t.pending_writes or [] if w[1] in WRITES]
        seen = set()
        for _, channel, value in sorted(writes, key=lambda w: list(WRITES).index(w[1])):
            # LangGraph saves a resume value both for the graph and for its task: show it once.
            for item in value if isinstance(value, list) else [value]:
                item = getattr(item, "value", item)
                if (key := (channel, json.dumps(item, default=str))) not in seen:
                    seen.add(key)
                    out.append(block(WRITES[channel], item))
    status = await graph.aget_state(config)
    out.append(f"\n===== state: next={list(status.next)} =====\n")
    for key in ("status", "result", "violations", "policy_notes", "action_result"):
        if status.values.get(key) not in (None, "", [], {}):
            out.append(block(key, status.values[key]))
    return out


def style(line: str) -> str | None:
    if not (match := HEADING.match(line)):
        return None
    marker, title = match.groups()
    if marker != "---":
        return STYLES[marker]
    if title.startswith("tool result") and title.endswith("(error)"):
        return STYLES["error"]
    key = max((k for k in STYLES if title.startswith(k)), key=len, default=None)
    return STYLES.get(key)


def colour(text: str) -> str:
    """The transcript with its headings in colour."""
    return "\n".join(
        f"\x1b[{code}m{line}\x1b[0m" if (code := style(line)) else line for line in text.split("\n")
    )


def use_colour(stream=sys.stdout) -> bool:
    """Colour only on a terminal, and never when NO_COLOR is set (https://no-color.org)."""
    if os.environ.get("NO_COLOR") or not stream.isatty():
        return False
    if os.name == "nt":  # turn on ANSI escape codes in a Windows console
        import ctypes

        kernel = ctypes.windll.kernel32
        handle, mode = kernel.GetStdHandle(-11), ctypes.c_uint32()
        if kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel.SetConsoleMode(handle, mode.value | 0x0004)
    return True
