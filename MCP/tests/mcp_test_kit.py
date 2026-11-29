"""Shared helpers for calling the MCP services.

Used by test_all_mcp_tools.py (one-line report) and by the pytest suite in tests/.
Sample IDs come from the seeded cve_datastore; edit SAMPLES if your data differs.
"""
import json
import re
from datetime import date, datetime, timedelta, timezone

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

SERVICES = [
    ("cve-mcp", 8001),
    ("inventory-mcp", 8002),
    ("websearch-mcp", 8003),
    ("rag-mcp", 8004),
]

# Values used for required parameters (seeded cve_datastore).
TODAY = date.today()
SAMPLES = {
    "cve_id": "CVE-2026-109618",
    "cwe_id": 502,
    "capec_id": 10,
    "technique_id": "T1001",
    "product": "Apache Tomcat",
    "version": "10.1",
    "product_code": "core-app",
    "ci": "CI-56BFED2A22",
    "query": "How do we patch critical vulnerabilities?",
    "passage_id": "lifecycle:centos-linux-7-end-of-life.html:0",
    "url": "https://logging.apache.org/log4j/2.x/security.html",
    "sql": "SELECT 1 AS one",
    "finding_id": 1695,
    "option": "patch",
    "direction": "upstream",
    "planned_downtime": "1 hour",
    "instances_down": 1,
    "planned_start": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
    "component": "log4j",
    "domains": ["nvd.nist.gov"],
    # write-tool samples
    "status": "open",
    "reason": "tool smoke test",
    "approved_by": "smoke-test",
    "decision": "patch",
    "priority": "P2",
    "risk_score": 75.0,
    "lens_scores": "{}",
    "fix_target": "upgrade to a fixed version",
    "rationale": "automated tool smoke test",
    "due_date": (TODAY + timedelta(days=14)).isoformat(),
    "specialists": "[]",
    "models": "[]",
    "rounds": 1,
    "assessment_id": 1,
    "payload_hash": "smoke-test",
    "approval_token": "smoke-test",
}

# Optional arguments worth passing for tools with no required parameters.
EXTRA_ARGS = {
    "search_cves": {"text": "log4j"},
    "search_assets": {"text": "tomcat"},
    "describe_schema": {"schema": "app", "table": "knowledge_chunk"},
    # Tools whose required scope argument chooses one kind of data.
    "get_cve": {"part": "summary"},
    "get_fixed_versions": {"source": "inventory"},
    "get_attack_mapping": {"mapping": "direct"},
    "get_mitigations": {"kind": "kev"},
}

WRITE_TOOLS = {
    "create_assessment_draft",
    "record_assessment",
    "set_finding_status",
    "fetch_reference",
}


def service_url(port: int) -> str:
    return f"http://127.0.0.1:{port}/mcp"


def is_write(tool) -> bool:
    if tool.name in WRITE_TOOLS:
        return True
    return bool(re.search(r"\|\s*write\s*\]", tool.description or "", re.I))


def build_args(tool):
    """Return (arguments for the required params, names with no sample value)."""
    schema = tool.inputSchema or {}
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    args = {}
    missing = []
    extra = EXTRA_ARGS.get(tool.name, {})
    for name in required:
        if name in extra:
            continue
        if name in SAMPLES:
            args[name] = SAMPLES[name]
        elif "default" in props.get(name, {}):
            continue
        else:
            missing.append(name)
    args.update(extra)
    return args, missing


def text_of(result) -> str:
    parts = []
    for block in getattr(result, "content", None) or []:
        text = getattr(block, "text", None)
        if text:
            parts.append(text)
    if not parts and getattr(result, "structuredContent", None) is not None:
        parts.append(json.dumps(result.structuredContent, ensure_ascii=False))
    return "\n".join(parts)


def summarize(text, limit):
    """Return (display line, is_payload_error) from a tool result payload."""
    if not text:
        return "<empty>", False
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        parsed = None
    payload_error = False
    if isinstance(parsed, dict) and parsed.get("ok") is False:
        error = parsed.get("error") or {}
        label = f"ERR {error.get('code')}: {error.get('message')}"
        payload_error = True
    elif isinstance(parsed, dict) and parsed.get("ok") is True:
        label = "OK"
    else:
        label = "RAW"
    body = " ".join(text.split())
    if limit and len(body) > limit:
        body = body[:limit] + " ..."
    return f"{label}  {body}", payload_error


async def list_tools(port: int, timeout: float = 30.0):
    async with streamablehttp_client(service_url(port), timeout=timeout) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return (await session.list_tools()).tools


async def call_tool(port: int, name: str, args: dict, timeout: float = 120.0):
    async with streamablehttp_client(service_url(port), timeout=timeout) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await session.call_tool(name, args)
