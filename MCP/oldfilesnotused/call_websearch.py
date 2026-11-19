"""Manual MCP client for websearch-mcp (no direct internet access from this script).

Examples (from this folder):
  python call_websearch.py --tool web_search --query CVE-2026-132049
  python call_websearch.py --tool web_search --query "CVE-2026-132049 lldpd" --domain access.redhat.com
  python call_websearch.py --tool fetch_reference --url https://access.redhat.com/security/cve/CVE-2026-132049
  python call_websearch.py --tool get_vendor_references --cve-id CVE-2026-132049
"""

import argparse
import asyncio
import json

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

MCP_URL = "http://localhost:8003/mcp"


async def main() -> None:
    ap = argparse.ArgumentParser(description="Call a websearch-mcp tool over MCP")
    ap.add_argument(
        "--tool",
        default="web_search",
        choices=[
            "web_search",
            "fetch_reference",
            "get_vendor_references",
            "list_fetchable_references",
            "get_technology_references",
        ],
    )
    ap.add_argument("--query", default="CVE-2026-132049", help="query for web_search")
    ap.add_argument("--domain", action="append", default=[], help="include_domains (repeatable)")
    ap.add_argument("--cve-id", default="CVE-2026-132049")
    ap.add_argument("--url", default=None, help="URL for fetch_reference")
    ap.add_argument("--technology", default=None, help="technology for get_technology_references")
    ap.add_argument("--ci", default="", help="ci for get_technology_references")
    args = ap.parse_args()

    if args.tool == "web_search":
        tool_args = {"query": args.query, "domains": args.domain}
    elif args.tool == "fetch_reference":
        if not args.url:
            ap.error("--url is required for fetch_reference")
        tool_args = {"cve_id": args.cve_id, "url": args.url}
    elif args.tool == "get_technology_references":
        tool_args = {"ci": args.ci, "technology": args.technology}
    else:
        tool_args = {"cve_id": args.cve_id}

    async with streamablehttp_client(MCP_URL) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            res = await session.call_tool(args.tool, tool_args)
            if res.isError:
                print("MCP TOOL ERROR")
            for block in res.content or []:
                text = getattr(block, "text", None)
                if text is None:
                    continue
                try:
                    print(json.dumps(json.loads(text), indent=2, ensure_ascii=False))
                except (ValueError, TypeError):
                    print(text)


if __name__ == "__main__":
    asyncio.run(main())
