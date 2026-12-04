"""Render a thread's transcript from its LangGraph checkpoints, verbatim.

LangGraph keeps the checkpoints of the graph and of each agent run (a subgraph with its own
`checkpoint_ns`). The transcript goes through all of them in time order. It shows each new
message once (the user input, the thinking, the replies, the tool calls and results), and the
review requests, the reviewer's answers, and the errors. The system prompt is not in the
checkpoints, so it is not shown.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

from langchain_core.messages import BaseMessage

WRITES = {"__interrupt__": "review request", "__resume__": "reviewer answer", "__error__": "error"}


def text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(getattr(value, "model_dump", lambda: value)(), indent=2, default=str)


def block(title: str, body: Any = "") -> str:
    return f"--- {title} ---\n{text(body)}\n" if body not in ("", None) else f"--- {title} ---\n"


def thinking(message: BaseMessage) -> str:
    """The reasoning text of a reply. LangChain's `content_blocks` gives it in one format."""
    return "\n".join(
        b.get("reasoning", "") for b in message.content_blocks if b["type"] == "reasoning"
    )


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
