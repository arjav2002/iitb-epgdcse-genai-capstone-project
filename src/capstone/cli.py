"""Command line: run, review, resume, close, evaluate, compare, memory, prompts, forget, case,
and the graph."""

import argparse
import asyncio
import difflib
import glob
import json
import sys
from contextlib import AsyncExitStack
from pathlib import Path
from uuid import uuid4

from dotenv import load_dotenv
from langgraph.types import Command

from capstone import cases, console, evaluation, logs, memory, runtime
from capstone import workflow as workflows
from capstone.runtime import CLOSE, chat_model, open_graph
from capstone.settings import Settings, load_settings

log = logs.get_logger("capstone.cli")


def settings_of(args) -> Settings:
    return load_settings(args.config)


def show(value) -> None:
    print(json.dumps(value, indent=2, default=str))


async def run(args) -> int:
    async with open_graph(settings_of(args)) as graph:
        thread_id = args.thread or uuid4().hex
        request, config = runtime.request(args.request), runtime.thread(thread_id)
        async for update in graph.astream(request, config, stream_mode="updates"):
            show(runtime.jsonable(update))
        show(await runtime.status(graph, thread_id))
    return 0


async def review(args) -> int:
    decision = {"decision": args.decision, "reviewer": args.reviewer, "reason": args.reason}
    if args.sha:
        decision["payload_sha256"] = args.sha
    if args.payload:
        decision["payload"] = json.loads(Path(args.payload).read_text("utf-8"))
    async with open_graph(settings_of(args)) as graph:
        if (await runtime.status(graph, args.thread))["status"] != "awaiting_review":
            log.error("not_awaiting_review", thread_id=args.thread)
            return 2
        show(await runtime.run(graph, args.thread, Command(resume=decision)))
    return 0


async def resume(args) -> int:
    async with open_graph(settings_of(args)) as graph:
        show(await runtime.run(graph, args.thread, None))
    return 0


async def close(args) -> int:
    async with open_graph(settings_of(args)) as graph:
        outcome = await runtime.run(graph, args.thread, CLOSE)
        show(
            {
                "thread_id": args.thread,
                "status": outcome["status"],
                "memory_review": outcome["review"],
                "proposed_prompts": sorted(outcome["state"].get("proposed_prompts", {})),
            }
        )
    return 0


async def status(args) -> int:
    async with open_graph(settings_of(args)) as graph:
        show(await runtime.status(graph, args.thread))
    return 0


async def transcript(args) -> int:
    async with open_graph(settings_of(args), tools=[]) as graph:
        text = "\n".join(await console.render(graph, args.thread))
    print(text)
    return 0


async def draw(args) -> int:
    async with open_graph(settings_of(args), tools=[]) as graph:
        print(graph.get_graph().draw_mermaid())
    return 0


async def evaluate(args) -> int:
    settings = settings_of(args)
    # Eval runs must not propose memory from inside the graph: held-out cases would leak into
    # the playbook. Eval never closes a session, and reflexion is off as well, so no episode is
    # kept. Each case is one turn on a new thread, so no later turn reads a session fact, and
    # session upkeep is off too. Approved memory is still used. A case with `memory` is the one
    # exception: it runs on a second graph (below). `--reflect` proposes prompt
    # changes from failed dev cases only.
    features = settings.features.model_copy(update={"reflexion": False, "session_upkeep": False})
    settings = settings.model_copy(update={"features": features})
    cases = evaluation.load_cases(args.cases, args.split)
    if args.case:
        missing = sorted(set(args.case) - {c["case_id"] for c in cases})
        if missing:
            log.error("eval_case_not_found", cases=missing, path=args.cases)
            return 2
        cases = [c for c in cases if c["case_id"] in args.case]
    if args.reflect and any(c.get("split") != "dev" for c in cases):
        log.error("reflect_needs_dev_split", hint="use --split dev")
        return 2
    judge = (
        evaluation.judge_agent(
            chat_model(settings, settings.models.judge), settings.models.judge_retries
        )
        if (settings.models.judge)
        else None
    )
    async with AsyncExitStack() as stack:
        graph = await stack.enter_async_context(open_graph(settings))
        memory_graph = None
        if any("memory" in c for c in cases):
            # A memory case shows session memory and approved general memory, so it needs
            # session upkeep and the close, and it reads general memory, not a playbook.
            on = settings.features.model_copy(
                update={
                    "session_memory": True,
                    "session_upkeep": True,
                    "reflexion": True,
                    "episodic_memory": False,
                    "procedural_memory": False,
                }
            )
            kept = settings.memory.model_copy(update={"playbook": ""})
            memory_graph = await stack.enter_async_context(
                open_graph(settings.model_copy(update={"features": on, "memory": kept}))
            )
        report = await evaluation.evaluate(
            graph, cases, judge, args.timeout, args.repeat, settings.action_tools, memory_graph
        )
    report = {"config": settings.version, **report}
    if args.reflect:
        costs = evaluation.CostRecorder()
        model = chat_model(settings, settings.models.default)
        model = model.model_copy(update={"callbacks": [*(model.callbacks or []), costs]})
        report["proposed_prompts"] = await evaluation.reflect(
            settings, model, report["runs"][-1]["rows"], cases
        )
        report["reflect_cost"] = {
            "cost": round(costs.cost, 6),
            "unpriced_calls": costs.unpriced_calls,
        }
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2, default=str), "utf-8")
    show(
        {
            "config": report["config"],
            "summaries": [r["summary"] for r in report["runs"]],
            "pass_rate_spread": report["pass_rate_spread"],
            **({"reflect_cost": report["reflect_cost"]} if "reflect_cost" in report else {}),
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
    judge = evaluation.judge_agent(
        chat_model(settings, settings.models.judge), settings.models.judge_retries
    )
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
    async with open_graph(settings_of(args), tools=[]) as graph:
        store = graph.store
        if args.action == "list":
            show(await memory.listed(store, args.kind, args.archived))
        elif args.action == "review":
            return await memory_review(graph, args)
        elif args.action == "freeze":
            items = await memory.freeze(store, args.name)
            show({"playbook": args.name, "items": items})
        elif args.action == "reindex":
            show({"reindexed": await memory.reindex(store)})
    return 0


async def memory_review(graph, args) -> int:
    """Answer a thread's general-memory review: a LangChain `HITLResponse`, from a JSON file
    (`{"decisions": [...]}`), or approve or reject every request."""
    if not args.thread:
        log.error("review_needs_thread", hint="use --thread")
        return 2
    current = await runtime.status(graph, args.thread)
    asked = [r for r in current["review"] if "action_requests" in r]
    if not asked:
        log.error("no_memory_review", thread_id=args.thread)
        return 2
    count = len(asked[0]["action_requests"])
    if args.decisions:
        response = json.loads(Path(args.decisions).read_text("utf-8"))
    elif args.all in ("approve", "reject"):
        response = {"decisions": [{"type": args.all}] * count}
    else:
        show(asked[0])
        return 0
    show(await runtime.run(graph, args.thread, Command(resume=response)))
    return 0


async def prompts_command(args) -> int:
    """Print the proposed prompt changes of a thread as a diff of the prompts in code."""
    settings = settings_of(args)
    current = workflows.load(settings.workflow).agent_prompts()
    async with open_graph(settings, tools=[]) as graph:
        proposed = (await runtime.status(graph, args.thread))["state"].get("proposed_prompts", {})
    for agent, text in sorted(proposed.items()):
        before = current.get(agent, "").splitlines(keepends=True)
        after = (text + "\n").splitlines(keepends=True)
        print(
            "".join(difflib.unified_diff(before, after, f"{agent} (code)", f"{agent} (proposed)"))
        )
    return 0


async def case_command(args) -> int:
    """Eval cases, with no model or server. The tool names come from the MCP server files and
    the configured workflow."""
    settings = settings_of(args)
    tools = cases.known_tools(args.mcp, settings.workflow)
    if args.action == "tools":
        found = cases.mcp_tools(args.mcp)
        for name in sorted(found):
            tool = found[name]
            print(f"{name:32} {tool.server:16} {'write' if tool.write else 'read'}")
        for name in sorted(tools - set(found)):
            print(f"{name:32} {'engine':16} read")
        return 0
    if args.action == "check":
        found = cases.check_all(args.cases, tools)
        print("\n".join(found) if found else "All cases are fine.")
        return 1 if found else 0
    case = json.loads(Path(args.file).read_text("utf-8")) if args.file else cases.ask()
    try:
        path = cases.add(case, args.cases, tools)
    except ValueError as error:
        print(f"Not added: {error}")
        return 1
    print(f"Added {case['case_id']} to {path}")
    return 0


async def compare(args) -> int:
    # PowerShell and cmd do not expand `*`, so expand each pattern here.
    paths = [Path(p) for given in args.reports for p in sorted(glob.glob(given)) or [given]]
    stems = [p.stem for p in paths]
    reports = {
        (p.stem if stems.count(p.stem) == 1 else f"{p.parent.name}/{p.stem}"): json.loads(
            p.read_text("utf-8")
        )
        for p in paths
    }
    print(evaluation.compare(reports))
    return 0


async def forget(args) -> int:
    async with open_graph(settings_of(args), tools=[]) as graph:
        show(await runtime.forget_thread(graph, args.thread))
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="capstone")
    root.add_argument("--config", default="configs/cve.json")
    root.add_argument("--log-level", default="INFO")
    commands = root.add_subparsers(dest="command", required=True)

    p = commands.add_parser("run")
    p.add_argument("request")
    p.add_argument("--thread")
    p.set_defaults(handler=run)

    p = commands.add_parser("review")
    p.add_argument("thread")
    p.add_argument("decision", choices=["approve", "edit", "reject"])
    p.add_argument("--reviewer", required=True)
    p.add_argument("--reason", default="")
    p.add_argument("--sha", help="The payload_sha256 that you approve.")
    p.add_argument("--payload", help="A JSON file with the edited action.")
    p.set_defaults(handler=review)

    for name, handler in (
        ("resume", resume),
        ("status", status),
        ("close", close),
        ("transcript", transcript),
    ):
        p = commands.add_parser(name)
        p.add_argument("thread")
        p.set_defaults(handler=handler)

    commands.add_parser("graph").set_defaults(handler=draw)

    p = commands.add_parser("eval")
    p.add_argument("cases", help="A JSONL file or a folder of them.")
    p.add_argument("--split", help="Only the cases of this split, for example dev or static.")
    p.add_argument(
        "--case", action="append", help="Only this case ID. Give it again for more cases."
    )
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

    p = commands.add_parser("compare", help="One Markdown table of eval reports (eval --out).")
    p.add_argument("reports", nargs="+")
    p.set_defaults(handler=compare)

    p = commands.add_parser("memory", help="General memory: list, review, freeze, reindex.")
    p.add_argument("action", choices=["list", "review", "freeze", "reindex"])
    p.add_argument("--kind", choices=list(memory.KINDS), default="semantic")
    p.add_argument("--archived", action="store_true", help="List the archive.")
    p.add_argument("--thread", help="For review: the closed thread.")
    p.add_argument("--decisions", help='For review: a JSON file {"decisions": [...]}.')
    p.add_argument("--all", choices=["approve", "reject"], help="For review: one decision.")
    p.add_argument("--name", help="Playbook name for freeze.")
    p.set_defaults(handler=memory_command)

    p = commands.add_parser("prompts", help="Show proposed prompt changes as a diff.")
    p.add_argument("action", choices=["diff"])
    p.add_argument("thread")
    p.set_defaults(handler=prompts_command)

    p = commands.add_parser("forget", help="Delete a thread and its session memory.")
    p.add_argument("thread")
    p.set_defaults(handler=forget)

    p = commands.add_parser("case", help="Eval cases: add one, check them all, list the tools.")
    p.add_argument("action", choices=["add", "check", "tools"])
    p.add_argument("--file", help="For add: a JSON file with one case. It can span lines.")
    p.add_argument("--cases", default="cases", help="The folder with dev/ and held_out/.")
    p.add_argument("--mcp", default="MCP", help="The folder with the MCP server files.")
    p.set_defaults(handler=case_command)
    return root


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    args = parser().parse_args(argv)
    logs.configure(args.log_level)
    # psycopg's async connections cannot use the Windows default (Proactor) event loop.
    loop = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    return asyncio.run(args.handler(args), loop_factory=loop)


if __name__ == "__main__":
    raise SystemExit(main())
