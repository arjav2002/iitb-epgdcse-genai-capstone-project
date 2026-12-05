#!/usr/bin/env python3
"""Call every tool on every MCP service once and print its raw output.

Usage (one line, from the MCP folder):
    python .\\tests\\test_all_mcp_tools.py
    python .\\tests\\test_all_mcp_tools.py --include-writes
    python .\\tests\\test_all_mcp_tools.py --only cve-mcp,rag-mcp
    python .\\tests\\test_all_mcp_tools.py --tool eol_status,search_knowledge
    python .\\tests\\test_all_mcp_tools.py --full          # do not truncate output

Read tools run by default. Write tools are skipped unless --include-writes is
passed. Samples live in mcp_test_kit.py; the same helpers back the pytest suite
(pytest -q), so keep them in sync there.
"""
import argparse
import asyncio
import sys
import time
import traceback

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from mcp_test_kit import SERVICES, build_args, is_write, service_url, summarize, text_of


async def run_service(name, port, only_tools, include_writes, full, call_timeout):
    results = {"ok": 0, "err": 0, "skip": 0, "missing": 0}
    print(f"\n=== {name}  ({service_url(port)})")
    try:
        async with streamablehttp_client(service_url(port), timeout=call_timeout) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                listed = await session.list_tools()
                tools = [t for t in listed.tools if not only_tools or t.name in only_tools]
                print(f"    {len(tools)} tool(s)")
                for tool in tools:
                    args, missing = build_args(tool)
                    if missing:
                        print(f"  {tool.name:28} NO-SAMPLE  missing required: {', '.join(missing)}")
                        results["missing"] += 1
                        continue
                    if is_write(tool) and not include_writes:
                        print(f"  {tool.name:28} SKIP       write tool (use --include-writes)")
                        results["skip"] += 1
                        continue
                    started = time.time()
                    try:
                        result = await session.call_tool(tool.name, args)
                        elapsed = int((time.time() - started) * 1000)
                        text = text_of(result)
                        line, payload_error = summarize(text, None if full else 700)
                        if getattr(result, "isError", False) or payload_error:
                            print(f"  {tool.name:28} ERROR      ({elapsed} ms) {line}")
                            results["err"] += 1
                        else:
                            print(f"  {tool.name:28} {elapsed:6d} ms  {line}")
                            results["ok"] += 1
                    except Exception as exc:
                        elapsed = int((time.time() - started) * 1000)
                        print(f"  {tool.name:28} EXCEPTION  ({elapsed} ms) {type(exc).__name__}: {exc}")
                        results["err"] += 1
    except Exception as exc:
        print(f"  SERVICE UNREACHABLE: {type(exc).__name__}: {exc}")
        traceback.print_exc(limit=1)
        results["err"] += 1
    return results


async def main():
    parser = argparse.ArgumentParser(description="Call every MCP tool once and print its output.")
    parser.add_argument("--include-writes", action="store_true", help="also call write tools (changes data)")
    parser.add_argument("--only", default="", help="comma-separated service names")
    parser.add_argument("--tool", default="", help="comma-separated tool names")
    parser.add_argument("--full", action="store_true", help="print full tool output")
    parser.add_argument("--timeout", type=float, default=120.0, help="per-request timeout in seconds")
    args_cli = parser.parse_args()

    wanted_services = {s.strip() for s in args_cli.only.split(",") if s.strip()}
    wanted_tools = {t.strip() for t in args_cli.tool.split(",") if t.strip()}

    totals = {"ok": 0, "err": 0, "skip": 0, "missing": 0}
    for name, port in SERVICES:
        if wanted_services and name not in wanted_services:
            continue
        result = await run_service(name, port, wanted_tools, args_cli.include_writes, args_cli.full, args_cli.timeout)
        for key in totals:
            totals[key] += result[key]

    print("\n=== summary")
    print(f"    called {totals['ok'] + totals['err']}, ok {totals['ok']}, error {totals['err']}, "
          f"skipped {totals['skip']} (write), no-sample {totals['missing']}")
    print("    Judge each line: OK = {'ok': true}; ERR = {'ok': false, 'error': {...}}.")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
