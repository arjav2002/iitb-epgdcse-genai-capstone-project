import argparse
import asyncio
import json
import os
import secrets
from pathlib import Path
from uuid import uuid4

from dotenv import load_dotenv

from capstone.config import Rule, load_settings
from capstone.schemas import CaseRecord, DecisionRequest, Option, Passage, ReviewRequest


async def smoke(approve: bool = False):
    from capstone.runtime import create_runtime

    os.environ.setdefault("CAPSTONE_APPROVAL_SECRET", secrets.token_urlsafe(48))
    settings = load_settings().model_copy(deep=True)
    settings.transport = "inprocess"
    settings.provider = "mock"
    settings.rules = [Rule(id="smoke-ready", path="facts.ready", op="eq", expected=True)]
    async with create_runtime(settings, memory=True) as runtime:
        text = "This wiring example does not establish which option is best."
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
                question="Review these wiring example options.",
                options=[
                    Option(id="one", title="Option one", facts={"ready": True}),
                    Option(id="two", title="Option two", facts={"ready": False}),
                ],
            ),
        )
        await runtime.repository.save_case(case)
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
        print(
            json.dumps(
                {
                    "mode": "isolated synthetic smoke",
                    "status": case.status,
                    "payload_hash": case.payload_hash,
                    "record_id": case.record_id,
                },
                indent=2,
            )
        )
        expected = "recorded" if approve else "awaiting_review"
        if case.status != expected:
            raise SystemExit(f"Expected {expected}, received {case.status}.")


def main():
    load_dotenv()
    parser = argparse.ArgumentParser(description="Domain-neutral governed agent scaffold.")
    parser.add_argument("--config", default=os.environ.get("CAPSTONE_CONFIG"))
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--memory", action="store_true", help="Explicit ephemeral test mode.")
    graph = commands.add_parser("graph")
    graph.add_argument("--format", choices=["json", "mermaid"], default="mermaid")
    test = commands.add_parser("smoke")
    test.add_argument(
        "--approve", action="store_true", help="Approve the isolated memory-only test."
    )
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
    args = parser.parse_args()
    if args.config:
        os.environ["CAPSTONE_CONFIG"] = args.config
    if args.command == "serve":
        import uvicorn

        from capstone.api import create_app

        uvicorn.run(create_app(memory=args.memory), host=args.host, port=args.port)
    elif args.command == "mcp":
        from capstone.mcp_servers import build_server

        server = build_server(args.server, args.transport)
        options = {"host": args.host, "port": args.port} if args.transport == "http" else {}
        server.run(transport=args.transport, **options)
    elif args.command == "smoke":
        asyncio.run(smoke(args.approve))
    elif args.command == "migrate":
        from alembic import command
        from alembic.config import Config

        command.upgrade(Config("alembic.ini"), "head")
    elif args.command == "evaluate":
        from capstone.evaluation import evaluate

        asyncio.run(evaluate(load_settings(), args.cases, args.output, args.threshold))
    elif args.format == "json":
        print(load_settings().graph.model_dump_json(indent=2))
    else:
        print("flowchart TD")
        for node in load_settings().graph.nodes:
            for label, target in [("", node.next)] if node.next else list(node.routes.items()):
                edge = f"-->|{label}|" if label else "-->"
                print(f"  {node.name} {edge} {target}")


if __name__ == "__main__":
    main()
