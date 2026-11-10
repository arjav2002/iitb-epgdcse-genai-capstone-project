import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from fastmcp import Client

from capstone.core.config import FileConfig
from capstone.core.models import StrictModel
from capstone.core.security import DomainError
from capstone.modules.deliberation.services.policy import calculate_cost
from capstone.modules.knowledge.services.files import read_allowed_file
from capstone.modules.tools.clients.mcp import MCPTransport
from capstone.modules.tools.controllers.mcp import ServiceVerifier, build_server
from capstone.modules.tools.models.tools import ToolResult, ToolSpec
from capstone.modules.tools.services.tools import TOOL_SPECS, ToolServices


@pytest.mark.parametrize(
    ("name", "arguments", "error"),
    [
        ("knowledge.search", {"query": "wiring", "limit": 2}, None),
        ("knowledge.get_passage", {"passage_id": "passage"}, None),
        ("knowledge.read_file", {"root_id": "no-root", "path": "file.txt"}, "ROOT_NOT_ALLOWED"),
        ("records.query", {"query_name": "missing"}, "QUERY_NOT_ALLOWED"),
        ("policy.check", {"options": [{"id": "one", "title": "One", "facts": {}}]}, None),
        (
            "policy.calculate",
            {"amount": "2.50", "quantity": "3", "currency": "USD", "period": "month"},
            None,
        ),
        ("decisions.record", {"payload": {}, "approval_token": "x"}, "INVALID_INPUT"),
    ],
)
async def test_each_tool_returns_structured_result(runtime, name, arguments, error):
    result = await runtime.tools.services.call(name, arguments, "local")
    assert isinstance(result, ToolResult)
    assert (result.error.code if result.error else None) == error


async def test_mcp_contracts(runtime):
    for name in ["knowledge", "records", "policy", "decisions"]:
        server = build_server(name, tool_services=runtime.tools.services)
        async with Client(server) as client:
            tools = await client.list_tools()
            assert tools
            assert all(tool.inputSchema["type"] == "object" for tool in tools)
            if name == "policy":
                result = await client.call_tool(
                    "calculate",
                    {"amount": "2", "quantity": "3", "currency": "USD", "period": "day"},
                )
                assert result.structured_content["data"]["amount"] == "6"


async def test_read_role_cannot_write(runtime):
    with pytest.raises(DomainError, match="Only the approved"):
        await runtime.tools.call(
            "decisions.record",
            {},
            role="proposer",
            tenant="local",
            allowlist=["decisions.record"],
        )


async def test_tools_can_be_disabled(runtime):
    runtime.settings.features.tools = False
    with pytest.raises(DomainError, match="cannot use"):
        await runtime.tools.call(
            "knowledge.search",
            {"query": "wiring"},
            role="proposer",
            tenant="local",
            allowlist=["knowledge.search"],
        )


async def test_direct_unsigned_write_fails(runtime):
    case = await runtime.run("local", "case")
    result = await runtime.tools.services.call(
        "decisions.record",
        {"payload": case.payload.model_dump(mode="json"), "approval_token": "invalid"},
        "local",
    )
    assert result.error.code == "APPROVAL_INVALID"
    assert not runtime.repository.records


async def test_signed_payload_changes_are_rejected(runtime):
    case = await runtime.run("local", "case")
    token = runtime.signer.issue(case.payload, "reviewer")
    changed = case.payload.model_copy(deep=True)
    changed.options[0].facts["ready"] = False
    with pytest.raises(DomainError, match="changed"):
        runtime.signer.verify(changed, token)
    expired = runtime.signer.issue(case.payload, "reviewer", lifetime=-1)
    with pytest.raises(DomainError, match="expired"):
        runtime.signer.verify(case.payload, expired)


async def test_write_is_idempotent_during_recovery(runtime):
    case = await runtime.run("local", "case")
    token = runtime.signer.issue(case.payload, "reviewer")
    case.status = "approved"
    await runtime.repository.save_case(case)
    args = {"payload": case.payload.model_dump(mode="json"), "approval_token": token}
    first = await runtime.tools.services.call("decisions.record", args, "local")
    second = await runtime.tools.services.call("decisions.record", args, "local")
    assert first.error is None
    assert second.data == first.data
    assert len(runtime.repository.records) == 1


async def test_mcp_authentication():
    reader = ServiceVerifier(False)
    assert await reader.verify_token("invalid") is None
    assert (await reader.verify_token("test-read-token")).scopes == ["read"]
    assert await reader.verify_token("test-action-token") is None


def test_mcp_http_health_and_auth(runtime):
    server = build_server("policy", transport="http", tool_services=runtime.tools.services)
    with TestClient(server.http_app()) as client:
        assert client.get("/health").status_code == 200
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        }
        headers = {"Accept": "application/json, text/event-stream"}
        assert client.post("/mcp", json=body, headers=headers).status_code == 401
        headers["Authorization"] = "Bearer test-read-token"
        assert client.post("/mcp", json=body, headers=headers).status_code == 200


def test_file_allowlist(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "note.txt").write_text("Small test note.", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("Outside.", encoding="utf-8")
    config = FileConfig(roots={"notes": str(root)})
    assert read_allowed_file(config, "notes", "note.txt")["text"] == "Small test note."
    for path in [str(Path("..") / "outside.txt"), str(tmp_path / "outside.txt"), ".env", "bad.exe"]:
        with pytest.raises(DomainError, match="path|type"):
            read_allowed_file(config, "notes", path)
    config.max_bytes = 2
    with pytest.raises(DomainError, match="size limit"):
        read_allowed_file(config, "notes", "note.txt")


def test_calculator_uses_decimal_and_units():
    assert calculate_cost("0.1", "3", "USD", "month")["amount"] == "0.3"
    for amount in ["NaN", "Infinity", "-1", "invalid"]:
        with pytest.raises(DomainError):
            calculate_cost(amount, "1", "USD", "month")


def test_model_prompt_preserves_json_examples():
    text = Path("prompts") / "agent.txt"
    prompt = text.read_text().replace("{role}", "critic").replace("{task}", "Review.")
    assert json.loads(prompt.split("Missing support: ")[1].splitlines()[0])["evidence_gap"]


async def test_mcp_connection_errors_are_explicit(monkeypatch):
    transport = MCPTransport("stdio")

    async def fail(spec, arguments):
        raise ExceptionGroup("connection", [httpx.ConnectError("connection unavailable")])

    monkeypatch.setattr(transport, "_call", fail)
    with pytest.raises(DomainError, match="connection failed") as failure:
        await transport.call(TOOL_SPECS["knowledge.search"], {"query": "wiring"})
    assert failure.value.retryable


async def test_registering_tool_does_not_change_other_runtimes(runtime):
    class EchoInput(StrictModel):
        value: str

    async def echo(arguments, tenant):
        return {"value": arguments.value, "tenant": tenant}

    service = runtime.tools.services
    service.register("policy.echo", ToolSpec("policy", "echo", "read", EchoInput), echo)
    result = await runtime.tools.call(
        "policy.echo", {"value": "test"}, role="custom", tenant="local", allowlist=["policy.echo"]
    )
    assert result == {"value": "test", "tenant": "local"}
    other = ToolServices(runtime.settings, runtime.repository, service.retriever, runtime.signer)
    assert "policy.echo" not in other.specs
