"""Render a thread's transcript from its LangGraph checkpoints, verbatim.

LangGraph keeps one checkpoint for each step of the engine graph, and one for each step of
each agent subgraph (namespace `<node>:<task id>`, then `|1`, `|2`, ... for each further agent
run in the same task). The transcript shows, in order, each engine step with its user input,
its tool calls and results, its errors, its review requests and the reviewer's answers, and
each agent run with every message that the model got and every reply, with its thinking and
tool calls. The system prompt is not in the checkpoints, so it is not shown.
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
    "=====": "1;97;44",  # engine step: bold white on blue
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
    "agent error": "1;97;41",
    "model error": "1;97;41",
}
HEADING = re.compile(r"^(=====|-----|---) (.*?)(?: (?:=====|-----|---))?$")
RESUME = "__resume__"
ERROR = "__error__"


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
    tuples = [t async for t in graph.checkpointer.alist(config)]
    by_id = {t.config["configurable"]["checkpoint_id"]: t for t in tuples}
    runs: dict[str, list] = {}
    for t in tuples:
        if ns := t.config["configurable"]["checkpoint_ns"]:
            runs.setdefault(ns, []).append(t)
    steps = [s async for s in graph.aget_state_history(config)][::-1]
    out, shown = [], set()

    def once(message: BaseMessage) -> bool:
        # An agent gets the user's request as a new message, so a human message is matched by
        # its text.
        same = message.type == "human" or not message.id
        key = json.dumps([message.type, message.content], default=str) if same else message.id
        if key in shown:
            return False
        shown.add(key)
        return True

    for snapshot in steps:
        own = by_id.get(snapshot.config["configurable"]["checkpoint_id"])
        for task in snapshot.tasks:
            out.append(f"\n===== {task.name} =====\n")
            result = task.result if isinstance(task.result, dict) else {}
            for message in result.get("messages") or []:
                if isinstance(message, BaseMessage) and once(message):
                    out.extend(render_message(message))
            prefix = f"{task.name}:{task.id}"
            agent_runs = sorted(
                (ns for ns in runs if ns.split("|")[0] == prefix),
                key=lambda ns: min(t.checkpoint["ts"] for t in runs[ns]),
            )
            for n, ns in enumerate(agent_runs, 1):
                latest = max(runs[ns], key=lambda t: t.checkpoint["ts"])
                out.append(f"\n----- {task.name}: agent run {n} ({ns}) -----\n")
                for message in latest.checkpoint["channel_values"].get("messages", []):
                    if once(message):
                        out.extend(render_message(message, user=f"input to {task.name}"))
                for _, channel, value in latest.pending_writes or []:
                    if channel == ERROR:
                        out.append(block("agent error", value))
            for interrupt in task.interrupts:
                out.append(block("review request", interrupt.value))
            if task.error:
                out.append(block(f"error in {task.name}", task.error))
        for _, channel, value in (own.pending_writes if own else None) or []:
            if channel == RESUME:
                out.append(block("reviewer answer", value))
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
