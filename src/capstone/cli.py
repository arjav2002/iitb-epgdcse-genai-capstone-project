"""Command line: run, review, resume, close, evaluate, manage memory, and draw the graph."""

import argparse
import asyncio
import json
from pathlib import Path
from uuid import uuid4

from dotenv import load_dotenv

from capstone import evaluation, logs, memory
from capstone.runtime import chat_model, open_engine
from capstone.settings import Settings, load_settings

log = logs.get_logger("capstone.cli")


def settings_of(args) -> Settings:
    return load_settings(args.config)


def show(value) -> None:
    print(json.dumps(value, indent=2, default=str))


async def run(args) -> int:
    async with open_engine(settings_of(args)) as engine:
        thread_id = args.thread or uuid4().hex
        stream = engine.stream(thread_id, args.request, tenant=args.tenant, user_id=args.user)
        async for update in stream:
            show(update)
        show(await engine.status(thread_id))
    return 0


async def review(args) -> int:
    decision = {"decision": args.decision, "reviewer": args.reviewer, "reason": args.reason}
    if args.sha:
        decision["payload_sha256"] = args.sha
    if args.payload:
        decision["payload"] = json.loads(Path(args.payload).read_text("utf-8"))
    async with open_engine(settings_of(args)) as engine:
        if (await engine.status(args.thread))["status"] != "awaiting_review":
            log.error("not_awaiting_review", thread_id=args.thread)
            return 2
        show(await engine.run(args.thread, decision=decision))
    return 0


async def resume(args) -> int:
    async with open_engine(settings_of(args)) as engine:
        show(await engine.run(args.thread))
    return 0


async def close(args) -> int:
    async with open_engine(settings_of(args)) as engine:
        outcome = await engine.close(args.thread)
        show({"thread_id": args.thread, "proposed": outcome["state"].get("proposed")})
    return 0


async def status(args) -> int:
    async with open_engine(settings_of(args)) as engine:
        show(await engine.status(args.thread))
    return 0


async def graph(args) -> int:
    async with open_engine(settings_of(args), tools=[]) as engine:
        print(engine.graph.get_graph().draw_mermaid())
    return 0


async def evaluate(args) -> int:
    settings = settings_of(args)
    # Eval runs must not propose memory from inside the graph: held-out cases would leak into
    # the playbook. Eval never closes a session, and reflexion is off as well, so no episode is
    # kept. Approved memory is still used. `--reflect` proposes prompt changes from failed dev
    # cases only.
    features = settings.features.model_copy(update={"reflexion": False})
    settings = settings.model_copy(update={"features": features})
    cases = evaluation.load_cases(args.cases, args.split)
    if args.reflect and any(c.get("split") != "dev" for c in cases):
        log.error("reflect_needs_dev_split", hint="use --split dev")
        return 2
    judge = (
        evaluation.judge_agent(chat_model(settings, settings.models.judge))
        if (settings.models.judge)
        else None
    )
    async with open_engine(settings) as engine:
        report = await evaluation.evaluate(engine, cases, judge, args.timeout, args.repeat)
        if args.reflect:
            model = chat_model(settings, settings.models.default)
            report["proposed_prompts"] = await evaluation.reflect(
                engine, model, report["runs"][-1]["rows"], cases
            )
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2, default=str), "utf-8")
    show(
        {
            "config": report["config"],
            "summaries": [r["summary"] for r in report["runs"]],
            "pass_rate_spread": report["pass_rate_spread"],
        }
    )
    if args.min_pass_rate is not None and not evaluation.gate(report, args.min_pass_rate):
        log.error("eval_gate_failed", min_pass_rate=args.min_pass_rate)
        return 1
    return 0


async def kappa(args) -> int:
    """Labels file: JSON lines with request, answer, rubric, and human (true or false)."""
    settings = settings_of(args)
    if not settings.models.judge:
        log.error("judge_not_configured", hint="set models.judge")
        return 2
    judge = evaluation.judge_agent(chat_model(settings, settings.models.judge))
    rows = [json.loads(x) for x in Path(args.labels).read_text("utf-8").splitlines() if x]
    verdicts = [await evaluation.judge(judge, r["rubric"], r["request"], r["answer"]) for r in rows]
    judged = [v.passes for v in verdicts]
    human = [bool(r["human"]) for r in rows]
    disagreements = [
        {"request": r["request"], "human": h, "judge": v.passes, "reason": v.reason}
        for r, h, v in zip(rows, human, verdicts, strict=True)
        if h != v.passes
    ]
    show(
        {
            "labels": len(rows),
            "kappa": evaluation.cohen_kappa(judged, human),
            "disagreements": disagreements,
        }
    )
    return 0


async def memory_command(args) -> int:
    async with open_engine(settings_of(args), tools=[]) as engine:
        store = engine.store
        if args.action == "list":
            show(await memory.listed(store, args.kind, args.status, args.tenant or ...))
        elif args.action == "edit":
            content = json.loads(Path(args.content).read_text("utf-8"))
            show(await memory.edit(store, args.kind, args.key, content, args.reviewer))
        elif args.action == "review":
            review = (args.kind, args.key, args.approve, args.reviewer, args.reason)
            show(await memory.review(store, *review))
        elif args.action == "delete":
            await memory.delete(store, args.kind, args.key)
        elif args.action == "freeze":
            items = await memory.freeze(store, args.name, args.tenant)
            show({"playbook": args.name, "items": items})
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="capstone")
    root.add_argument("--config", default="configs/base.json")
    root.add_argument("--log-level", default="INFO")
    commands = root.add_subparsers(dest="command", required=True)

    p = commands.add_parser("run")
    p.add_argument("request")
    p.add_argument("--thread")
    p.add_argument("--tenant", help="The organization (used when memory.tenants is on).")
    p.add_argument("--user", help="The user of a new thread (default: anonymous).")
    p.set_defaults(handler=run)

    p = commands.add_parser("review")
    p.add_argument("thread")
    p.add_argument("decision", choices=["approve", "edit", "reject"])
    p.add_argument("--reviewer", required=True)
    p.add_argument("--reason", default="")
    p.add_argument("--sha", help="The payload_sha256 that you approve.")
    p.add_argument("--payload", help="A JSON file with the edited action.")
    p.set_defaults(handler=review)

    for name, handler in (("resume", resume), ("status", status), ("close", close)):
        p = commands.add_parser(name)
        p.add_argument("thread")
        p.set_defaults(handler=handler)

    commands.add_parser("graph").set_defaults(handler=graph)

    p = commands.add_parser("eval")
    p.add_argument("cases", help="A JSONL file or a folder of them.")
    p.add_argument("--split", choices=["dev", "heldout"])
    p.add_argument("--repeat", type=int, default=1)
    p.add_argument("--timeout", type=float, default=300)
    p.add_argument("--min-pass-rate", type=float)
    p.add_argument(
        "--reflect", action="store_true", help="Propose prompt changes from failed cases."
    )
    p.add_argument("--out")
    p.set_defaults(handler=evaluate)

    p = commands.add_parser("kappa")
    p.add_argument("labels")
    p.set_defaults(handler=kappa)

    p = commands.add_parser("memory", help="Review general memory, and freeze a playbook.")
    p.add_argument("action", choices=["list", "edit", "review", "delete", "freeze"])
    p.add_argument("--kind", choices=list(memory.KINDS), default="semantic")
    p.add_argument("--status", choices=memory.STATUSES)
    p.add_argument("--key")
    p.add_argument("--content", help="For edit: a JSON file with the new content.")
    p.add_argument("--approve", action=argparse.BooleanOptionalAction, default=False)
    p.add_argument("--reviewer", default="")
    p.add_argument("--reason", default="")
    p.add_argument("--name", help="Playbook name for freeze.")
    p.add_argument("--tenant", help="Only shared items and this tenant's items.")
    p.set_defaults(handler=memory_command)
    return root


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    args = parser().parse_args(argv)
    logs.configure(args.log_level)
    return asyncio.run(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
