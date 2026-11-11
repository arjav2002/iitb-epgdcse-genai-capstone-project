import argparse
import asyncio
import json
import os
import secrets
import time
from pathlib import Path
from uuid import uuid4

import httpx
from dotenv import load_dotenv
from pydantic import ValidationError

from capstone.core.config import GraphConfig, Rule, load_settings, require_env
from capstone.core.security import DomainError, scrub_data
from capstone.modules.deliberation.models.decision import (
    CaseRecord,
    DecisionRequest,
    Option,
    ReviewRequest,
)
from capstone.modules.knowledge.models.passage import Passage


def _print_graph(configuration: GraphConfig, output_format: str):
    if output_format == "json":
        print(configuration.model_dump_json(indent=2))
        return
    print("flowchart TD")
    for node in configuration.nodes:
        for label, target in [("", node.next)] if node.next else node.routes.items():
            edge = f"-->|{label}|" if label else "-->"
            print(f"  {node.name} {edge} {target}")


async def smoke(
    approve: bool = False,
    provider: str | None = None,
    model: str | None = None,
    report: Path | None = None,
):
    from capstone.core.runtime import create_runtime

    os.environ.setdefault("CAPSTONE_APPROVAL_SECRET", secrets.token_urlsafe(48))
    settings = load_settings().model_copy(deep=True)
    settings.transport = "inprocess"
    if provider is not None:
        settings.provider = provider
    if settings.provider == "openai":
        require_env("CAPSTONE_MODEL_KEY")
    if model is not None:
        for agent in settings.agents.values():
            agent.model = model
    settings.rules = [Rule(id="smoke-ready", path="facts.ready", op="eq", expected=True)]
    started = time.monotonic()
    async with create_runtime(settings, memory=True) as runtime:
        text = (
            "This is a wiring test, not a business decision. "
            "Option one has ready=true. Option two has ready=false. "
            "The test ranks one before two."
        )
        embedder = runtime.tools.services.retriever.embedder
        await runtime.repository.put_passages(
            [
                Passage(
                    id="smoke-passage",
                    tenant_id="smoke",
                    source="synthetic-smoke",
                    date="2026-01-01",
                    version="1",
                    text=text,
                    embedding=await embedder.embed(text),
                    embedding_model=embedder.model_id,
                ),
            ]
        )
        case = CaseRecord(
            id=str(uuid4()),
            tenant_id="smoke",
            request=DecisionRequest(
                question=(
                    "Run only the wiring test described in the evidence. Rank one before two. "
                    "Use the supplied facts and cite the passage. Do not make a business decision."
                ),
                options=[
                    Option(id="one", title="Option one", facts={"ready": True}),
                    Option(id="two", title="Option two", facts={"ready": False}),
                ],
            ),
        )
        await runtime.repository.save_case(case)
        failure = None
        try:
            case = await runtime.run("smoke", case.id)
            if approve:
                case = await runtime.review(
                    "smoke",
                    case.id,
                    ReviewRequest(
                        action="approve",
                        payload_hash=case.payload_hash,
                        reason="Approve only this in-memory wiring test.",
                    ),
                    "smoke-reviewer",
                )
        except (DomainError, ValidationError, httpx.HTTPError) as error:
            case = await runtime.repository.get_case("smoke", case.id)
            failure = (
                error.code
                if isinstance(error, DomainError)
                else f"HTTP_{error.response.status_code}"
                if isinstance(error, httpx.HTTPStatusError)
                else type(error).__name__
            )
        events = await runtime.repository.events("smoke", case.id)
        calls = [event for event in events if event.kind == "model_call"]
        checkpoint = await runtime.graph.aget_state(runtime._config("smoke", case.id))
        result = {
            "mode": "isolated synthetic smoke",
            "provider": settings.provider,
            "status": case.status,
            "payload_status": case.payload.status if case.payload else None,
            "payload_hash": case.payload_hash,
            "record_id": case.record_id,
            "model_calls": len(calls),
            "roles": list(dict.fromkeys(event.node for event in calls)),
            "models": list(dict.fromkeys(event.data["model"] for event in calls)),
            "request_ids": [
                event.data["request_id"] for event in calls if event.data.get("request_id")
            ],
            "responses": [
                {
                    "role": event.node,
                    "model": event.data.get("response_model"),
                    "request_id": event.data.get("request_id"),
                }
                for event in calls
            ],
            "nodes_completed": [event.node for event in events if event.kind == "node_completed"],
            "checkpoint_saved": bool(checkpoint.values),
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "error": failure,
            "agent_results": scrub_data(checkpoint.values.get("outputs", {})),
            "decision": scrub_data(case.payload.model_dump(mode="json")) if case.payload else None,
        }
        if report is not None:
            report.parent.mkdir(parents=True, exist_ok=True)
            report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    key: value
                    for key, value in result.items()
                    if key not in {"agent_results", "decision"}
                },
                indent=2,
            )
        )
        if failure:
            raise SystemExit(f"Smoke flow failed: {failure}. No decision success is claimed.")
        expected = "recorded" if approve else "awaiting_review"
        if case.status != expected:
            raise SystemExit(f"Expected {expected}, received {case.status}.")
        return result


async def run_workflow(
    cve: str | None, repo: Path | None, db: Path, thread: str, resume: bool
) -> dict:
    """Run or resume one thread of the CVE remediation workflow with a SQLite checkpointer."""
    from langchain_core.callbacks import UsageMetadataCallbackHandler
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    from capstone.workflow.context import Context
    from capstone.workflow.graph import builder

    usage = UsageMetadataCallbackHandler()
    config = {"configurable": {"thread_id": thread}, "callbacks": [usage]}
    start = None if resume else {"cve": cve.strip(), "repo": str(repo.absolute())}
    db.parent.mkdir(parents=True, exist_ok=True)
    async with AsyncSqliteSaver.from_conn_string(str(db)) as saver:
        app = builder.compile(checkpointer=saver)
        await app.ainvoke(start, config, context=Context())
        snapshot = await app.aget_state(config)
    return {
        "next": list(snapshot.next),
        "review": snapshot.interrupts[0].value if snapshot.interrupts else None,
        "state": snapshot.values,
        "usage": usage.usage_metadata,
    }


def main():
    parser = argparse.ArgumentParser(description="Domain-neutral governed agent scaffold.")
    parser.add_argument("--config", default=os.environ.get("CAPSTONE_CONFIG"))
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--memory", action="store_true", help="Explicit ephemeral test mode.")
    graph = commands.add_parser("graph")
    graph.add_argument("--format", choices=["json", "mermaid"], default="mermaid")
    graph.add_argument(
        "--workflow", action="store_true", help="Draw the CVE remediation workflow instead."
    )
    test = commands.add_parser("smoke")
    test.add_argument(
        "--approve", action="store_true", help="Approve the isolated memory-only test."
    )
    test.add_argument("--provider", choices=["mock", "openai"])
    test.add_argument("--model", help="Override all role models for this isolated sample.")
    test.add_argument("--report", type=Path, help="Write a report without credentials.")
    mcp = commands.add_parser("mcp")
    mcp.add_argument("server", choices=["knowledge", "records", "policy", "decisions"])
    mcp.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    mcp.add_argument("--host", default="127.0.0.1")
    mcp.add_argument("--port", type=int, default=8000)
    commands.add_parser("migrate")
    evaluate = commands.add_parser("evaluate")
    evaluate.add_argument("cases", type=Path)
    evaluate.add_argument("--output", type=Path, required=True)
    evaluate.add_argument("--threshold", type=float, default=1)
    run = commands.add_parser(
        "run", help="Run the CVE remediation workflow until it stops for human review."
    )
    run.add_argument("--cve", help="A CVE ID to fetch, or a saved raw CVE JSON record.")
    run.add_argument("--repo", type=Path, help="The repository folder.")
    run.add_argument("--db", type=Path, required=True, help="The SQLite checkpoint file.")
    run.add_argument("--thread", default="run", help="The checkpoint thread ID.")
    run.add_argument("--resume", action="store_true", help="Continue the thread after a failure.")
    run.add_argument("--report", type=Path, help="Write the final state to this JSON file.")
    args = parser.parse_args()
    if args.command == "run":
        if not args.resume and not (args.cve and args.repo):
            parser.error("--cve and --repo are required unless --resume is given")
        load_dotenv()
        report = asyncio.run(run_workflow(args.cve, args.repo, args.db, args.thread, args.resume))
        text = json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n"
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(text, encoding="utf-8")
        print(json.dumps({"next": report["next"], "awaiting_review": bool(report["review"])}))
        return
    if args.command == "graph" and args.workflow:
        from capstone.workflow.graph import graph as workflow

        print(workflow.get_graph().draw_mermaid())
        return
    load_dotenv()
    if args.config:
        os.environ["CAPSTONE_CONFIG"] = args.config
    if args.command == "serve":
        import uvicorn

        from capstone.api import create_app

        uvicorn.run(create_app(memory=args.memory), host=args.host, port=args.port)
    elif args.command == "mcp":
        from capstone.modules.tools.controllers.mcp import build_server

        server = build_server(args.server, args.transport)
        options = {"host": args.host, "port": args.port} if args.transport == "http" else {}
        server.run(transport=args.transport, **options)
    elif args.command == "smoke":
        asyncio.run(smoke(args.approve, args.provider, args.model, args.report))
    elif args.command == "migrate":
        from alembic import command
        from alembic.config import Config

        require_env("CAPSTONE_DATABASE_URL")
        command.upgrade(Config("alembic.ini"), "head")
    elif args.command == "evaluate":
        from capstone.modules.deliberation.services.evaluation import evaluate

        asyncio.run(evaluate(load_settings(), args.cases, args.output, args.threshold))
    else:
        _print_graph(load_settings().graph, args.format)


if __name__ == "__main__":
    main()
