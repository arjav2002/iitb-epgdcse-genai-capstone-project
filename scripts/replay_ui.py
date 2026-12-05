"""Replay stored runs in the UI, with no model calls and no tokens.

It serves the part of the LangGraph API that the UI uses (`ui/src/langgraphApi.js`) on
port 2024. Each run call plays the next stored step of the checkpoint logs (`runs/*.jsonl`,
`capstone.checkpoint_log`): a request, the close of the session, or a review reply.

    .venv\\Scripts\\python.exe scripts/replay_ui.py
    .venv\\Scripts\\python.exe scripts/replay_ui.py runs/a.jsonl runs/a-recall.jsonl

Then open the UI (`cd ui; npm run dev`) and click "Play next step" in the replay bar.
Stop `langgraph dev` first: both use port 2024.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import socket
import sys
from pathlib import Path
from uuid import uuid4

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RUNS = [
    "runs/eval-MEM-001-58a11aae.jsonl",
    "runs/eval-MEM-001-58a11aae-recall.jsonl",
]
HIDDEN = ("branch:", "__")


def kwargs(message: dict) -> dict:
    return message.get("kwargs", message) if isinstance(message, dict) else {}


def message_type(message: dict) -> str:
    ids = message.get("id") if isinstance(message, dict) else None
    return ids[-1] if isinstance(ids, list) and ids else str(kwargs(message).get("type", ""))


def short(value, limit: int = 1200) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text if len(text) <= limit else text[:limit] + "…"


def activity(message: dict) -> list[dict]:
    """The UI's tool events for one agent message, as `capstone.activity.messages` makes
    them. Schema tools (`Result`, `Plan`, ...) start with a capital letter and are left out."""
    k, kind = kwargs(message), message_type(message)
    events = []
    for call in k.get("tool_calls") or []:
        name = str(call.get("name") or "")
        if name and not name[:1].isupper():
            events.append(
                {"type": "tool_call", "name": name, "id": call.get("id"), "args": call.get("args")}
            )
    name = str(k.get("name") or "")
    if kind == "ToolMessage" and name and not name[:1].isupper():
        events.append(
            {
                "type": "tool_result",
                "name": name,
                "id": k.get("tool_call_id"),
                "status": k.get("status") or "success",
                "content": short(k.get("content")),
            }
        )
    return events


def step_kind(start: dict) -> tuple[str, str]:
    value = start.get("channel_values", {}).get("__start__") or {}
    if value.get("close"):
        return "close", ""
    return "request", str(value.get("request", ""))


def load_steps(path: Path, first: bool) -> list[dict]:
    """The steps of one log. A step starts at each root input checkpoint, and at the reply
    to a review (the `__resume__` write)."""
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    steps: list[dict] = []
    for row in rows:
        root = row.get("checkpoint_ns", "") == ""
        if root and row["kind"] == "checkpoint" and row["metadata"].get("source") == "input":
            kind, text = step_kind(row)
            steps.append({"kind": kind, "text": text, "rows": [], "file": path.name})
            continue
        resume = (
            root
            and row["kind"] == "writes"
            and any(w["channel"] == "__resume__" for w in row["writes"])
        )
        if resume and steps and steps[-1]["kind"] != "resume":
            value = next(w["value"] for w in row["writes"] if w["channel"] == "__resume__")
            steps.append(
                {"kind": "resume", "text": "", "resume": value, "rows": [], "file": path.name}
            )
            continue
        if steps:
            steps[-1]["rows"].append(row)
    for index, step in enumerate(steps):
        step["new_thread"] = index == 0 and not first
    return steps


def custom(data: dict) -> tuple[str, dict]:
    return "custom", data


def resume_events(resume: dict, values: dict) -> list[tuple[str, dict]]:
    """The events that `memory_review` in `capstone.graph` emits for a review reply."""
    if isinstance(resume, list):
        resume = resume[0] if resume else {}
    decisions = (resume or {}).get("decisions", [])
    events = [
        custom(
            {
                "type": "review_decision",
                "review": "memory",
                "decision": "submitted",
                "count": len(decisions),
            }
        )
    ]
    for asked, decision in zip(values.get("memory_requests") or [], decisions, strict=False):
        if decision.get("type") == "reject":
            continue
        args = decision.get("args") or asked.get("args") or {}
        events.append(
            custom(
                {
                    "type": "memory_store",
                    "scope": "general",
                    "action": args.get("action"),
                    "memory_kind": asked.get("name", "").removeprefix("manage_general_"),
                    "content": args.get("content"),
                }
            )
        )
    return events


def node_events(name: str, task_writes: list[dict]) -> list[dict]:
    """The guardrail, policy, and memory events that the node emits in `capstone.graph`. Runs
    logged before `capstone.activity` have none, so they are rebuilt from the node's writes
    with the same rules as the node."""
    wrote = {w["channel"]: w["value"] for w in task_writes}
    if name == "guard_input" and "status" in wrote:
        # The node writes `request` only when the guardrails are on.
        if "request" not in wrote:
            return [{"type": "guardrail", "stage": "input", "status": "off", "findings": []}]
        blocked = wrote["status"] == "blocked"
        return [
            {
                "type": "guardrail",
                "stage": "input",
                "status": "blocked" if blocked else "clear",
                "findings": wrote.get("guardrail_findings", []),
                "reason": wrote.get("scope_reason", ""),
            }
        ]
    if name == "remember" and isinstance(wrote.get("baseline"), dict):
        baseline = wrote["baseline"]
        return [
            {
                "type": "memory_store",
                "scope": "session",
                "action": "seed",
                "count": len(baseline),
                "items": [
                    item.get("content", item) if isinstance(item, dict) else item
                    for item in baseline.values()
                ],
            }
        ]
    if name == "policy" and "violations" in wrote:
        violations = wrote["violations"] or []
        return [
            {
                "type": "policy",
                "status": "blocked" if violations else "clear",
                "violations": violations,
                "notes": wrote.get("policy_notes", []),
            }
        ]
    if name == "guard_output" and "status" in wrote:
        if wrote["status"] == "blocked":
            findings = wrote.get("guardrail_findings", [])
            return [
                {"type": "guardrail", "stage": "output", "status": "blocked", "findings": findings}
            ]
        action = (wrote.get("result") or {}).get("action")
        return [
            {
                "type": "guardrail",
                "stage": "output",
                "status": "clear",
                "findings": [],
                "has_action": bool(action),
            }
        ]
    return []


def events_of(
    step: dict, values: dict, nodes: dict[str, list[str]], shown: set[str]
) -> tuple[list[tuple[str, dict]], list]:
    """The SSE events of one step, in the order the graph ran, and the review requests that
    are still open after it.

    The log is not in run order: a task's writes can come after the next checkpoint. So the
    order comes from the root checkpoints (by `metadata.step`). After each checkpoint, its
    tasks run: `tasks` (start), the agent's tool events, `updates`, `tasks` (result). Then
    the next checkpoint gives `values`, as in LangGraph's stream.

    `values` is the thread state. `nodes` (checkpoint id to its next nodes) and `shown` (agent
    message ids) carry over from the earlier steps. All three change in place."""
    rows = step["rows"]
    root = [r for r in rows if r.get("checkpoint_ns", "") == ""]
    checkpoints = sorted(
        (r for r in root if r["kind"] == "checkpoint"), key=lambda r: r["metadata"].get("step", 0)
    )
    writes: dict[str, dict[str, list]] = {}
    for row in root:
        if row["kind"] == "writes":
            tasks = writes.setdefault(row["checkpoint_id"], {})
            tasks.setdefault(row["task_id"], []).extend(row["writes"])
    agents: dict[str, list[dict]] = {}
    for row in rows:
        ns = row.get("checkpoint_ns", "")
        if ns and row["kind"] == "checkpoint":
            agents.setdefault(ns.split("|")[0].split(":", 1)[-1], []).append(row)

    events: list[tuple[str, dict]] = []
    interrupts: list = []

    def run_tasks(checkpoint_id: str) -> None:
        nonlocal interrupts
        branches = nodes.get(checkpoint_id, [])
        for index, (task_id, task_writes) in enumerate(writes.get(checkpoint_id, {}).items()):
            name = branches[min(index, len(branches) - 1)] if branches else "step"
            channels = [w["channel"] for w in task_writes]
            events.append(("tasks", {"id": task_id, "name": name, "input": None, "triggers": []}))
            if "__resume__" in channels:
                resume = next(w["value"] for w in task_writes if w["channel"] == "__resume__")
                events.extend(resume_events(resume, values))
            for row in agents.get(task_id, []):
                for message in row["channel_values"].get("messages", []) or []:
                    k = kwargs(message)
                    key = k.get("id") or json.dumps(k.get("content"), default=str)
                    if key not in shown and message_type(message) != "HumanMessage":
                        events.extend(custom(e) for e in activity(message))
                    shown.add(key)
            raised = [w["value"] for w in task_writes if w["channel"] == "__interrupt__"]
            events.extend(custom(e) for e in node_events(name, task_writes))
            for value in raised:
                interrupts = value
                for item in value:
                    requests = (item.get("value") or {}).get("action_requests")
                    events.append(
                        custom({"type": "review_request", "review": "memory", "requests": requests})
                    )
            changes = {
                w["channel"]: w["value"] for w in task_writes if not w["channel"].startswith(HIDDEN)
            }
            if changes:
                events.append(("updates", {name: changes}))
            events.append(
                (
                    "tasks",
                    {
                        "id": task_id,
                        "name": name,
                        "error": None,
                        "result": [[c, v] for c, v in changes.items()],
                        "interrupts": raised[0] if raised else [],
                    },
                )
            )

    # A reply to a review runs the task of a checkpoint from the step before.
    known = {c["checkpoint_id"] for c in checkpoints}
    for checkpoint_id in writes:
        if checkpoint_id not in known and checkpoint_id in nodes:
            run_tasks(checkpoint_id)
    for checkpoint in checkpoints:
        delta = checkpoint["channel_values"]
        values.update({k: v for k, v in delta.items() if not k.startswith(HIDDEN)})
        events.append(("values", dict(values)))
        nodes[checkpoint["checkpoint_id"]] = [
            k.removeprefix("branch:to:") for k in delta if k.startswith("branch:to:")
        ]
        run_tasks(checkpoint["checkpoint_id"])
    if step["kind"] == "resume":
        interrupts = []
    return events, interrupts


class Replay:
    def __init__(self, files: list[Path], delay: float):
        self.files, self.delay = files, delay
        self.reset()

    def reset(self) -> None:
        self.steps = [s for i, f in enumerate(self.files) for s in load_steps(f, i == 0)]
        self.position = 0
        self.threads: dict[str, dict] = {}
        self.nodes: dict[str, list[str]] = {}
        self.shown: set[str] = set()

    def summary(self) -> dict:
        def brief(step: dict) -> dict:
            return {k: step[k] for k in ("kind", "text", "file", "new_thread")}

        upcoming = self.steps[self.position] if self.position < len(self.steps) else None
        return {
            "files": [f.name for f in self.files],
            "position": self.position,
            "steps": [brief(s) for s in self.steps],
            "next": brief(upcoming) if upcoming else None,
        }


def app_for(replay: Replay) -> FastAPI:
    app = FastAPI(title="capstone replay")
    app.add_middleware(
        CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"]
    )

    def thread_of(thread_id: str) -> dict:
        if thread_id not in replay.threads:
            raise HTTPException(404, f"thread {thread_id} not found")
        return replay.threads[thread_id]

    @app.get("/replay")
    async def status() -> dict:
        return replay.summary()

    @app.post("/replay/reset")
    async def reset() -> dict:
        replay.reset()
        return replay.summary()

    @app.post("/assistants/search")
    async def assistants() -> list[dict]:
        return [{"assistant_id": "capstone", "graph_id": "capstone", "name": "replay"}]

    @app.post("/threads")
    async def threads() -> dict:
        thread_id = uuid4().hex
        replay.threads[thread_id] = {"values": {}, "interrupts": []}
        return {"thread_id": thread_id}

    @app.get("/threads/{thread_id}/state")
    async def state(thread_id: str) -> dict:
        thread = thread_of(thread_id)
        interrupts = thread["interrupts"]
        return {
            "values": thread["values"],
            "next": ["memory_review"] if interrupts else [],
            "tasks": [{"name": "memory_review", "interrupts": interrupts}] if interrupts else [],
            "interrupts": interrupts,
        }

    @app.post("/threads/{thread_id}/runs/stream")
    async def stream(thread_id: str, request: Request) -> StreamingResponse:
        thread = thread_of(thread_id)
        body = await request.json()
        if body.get("command", {}).get("resume") is not None:
            asked = "resume"
        elif (body.get("input") or {}).get("close"):
            asked = "close"
        else:
            asked = "request"
        if replay.position >= len(replay.steps):
            raise HTTPException(409, "The replay is at its end. Reset it to play again.")
        step = replay.steps[replay.position]
        if step["kind"] != asked:
            raise HTTPException(409, f"The next stored step is a {step['kind']}, not a {asked}.")
        replay.position += 1
        events, thread["interrupts"] = events_of(step, thread["values"], replay.nodes, replay.shown)

        async def sse():
            yield f"event: metadata\ndata: {json.dumps({'run_id': uuid4().hex})}\n\n"
            for event, data in events:
                await asyncio.sleep(replay.delay)
                yield f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"
            yield "event: end\ndata: null\n\n"

        return StreamingResponse(sse(), media_type="text/event-stream")

    return app


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "runs", nargs="*", default=DEFAULT_RUNS, help="Checkpoint logs, played in this order."
    )
    parser.add_argument("--port", type=int, default=2024)
    parser.add_argument(
        "--delay",
        type=float,
        default=0.15,
        help="Seconds between two events, so that the activity feed is readable.",
    )
    args = parser.parse_args()
    files = [p if p.is_absolute() else ROOT / p for p in map(Path, args.runs)]
    if missing := [str(f) for f in files if not f.exists()]:
        print(f"[!!] not found: {', '.join(missing)}", file=sys.stderr)
        return 1
    replay = Replay(files, args.delay)
    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", args.port)) == 0:
            print(
                f"[!!] port {args.port} is in use. Stop `langgraph dev` or the other replay.",
                file=sys.stderr,
            )
            return 1
    for i, step in enumerate(replay.steps, 1):
        print(f"[..] step {i}: {step['kind']:<7} {step['text'][:90]}")
    print(f"[ok] replay API on http://localhost:{args.port}")
    uvicorn.run(app_for(replay), host="127.0.0.1", port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
