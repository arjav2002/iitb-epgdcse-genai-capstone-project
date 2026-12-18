"""Live tests: one test per tool on each running MCP service.

    pytest -q                 # read-only tools (default)
    pytest -v -s              # show each tool's payload
    pytest -v -s --full       # do not truncate the payload
    pytest -m write           # mutating tools only (changes data)
    pytest -k eol_status      # single tool

Samples come from mcp_test_kit.py; a tool whose required parameter has no sample
is reported as a skip, not a failure.
"""
import asyncio
import json

import pytest

from mcp_test_kit import SERVICES, build_args, call_tool, is_write, list_tools, text_of


def collect():
    """Probe the live services once and build one test case per tool."""
    cases, down = [], []
    for name, port in SERVICES:
        try:
            tools = asyncio.run(list_tools(port))
        except Exception as exc:
            down.append(pytest.param(name, port, f"{type(exc).__name__}: {exc}", id=name))
            continue
        for tool in tools:
            args, missing = build_args(tool)
            cases.append(pytest.param(
                name, port, tool.name, args, missing,
                id=f"{name}::{tool.name}",
                marks=[pytest.mark.write] if is_write(tool) else [],
            ))
    return cases, down


CASES, DOWN = collect()


@pytest.mark.live
@pytest.mark.parametrize("service,port,tool_name,args,missing", CASES)
def test_tool(service, port, tool_name, args, missing, request):
    if missing:
        pytest.skip(f"no sample value for required params: {', '.join(missing)}")
    result = asyncio.run(call_tool(port, tool_name, args, timeout=request.config.getoption("--timeout")))
    text = text_of(result)
    print(f"\n{service}::{tool_name} -> {text if request.config.getoption('--full') else text[:700]}")
    assert not result.isError, f"transport error: {text}"
    try:
        payload = json.loads(text)
    except ValueError:
        pytest.fail(f"payload is not JSON: {text[:500]}")
    assert payload.get("ok") is True, f"tool returned an error payload: {text[:1000]}"


if DOWN:
    @pytest.mark.live
    @pytest.mark.parametrize("service,port,error", DOWN)
    def test_service_up(service, port, error):
        pytest.fail(f"{service} on :{port} unreachable: {error}")
