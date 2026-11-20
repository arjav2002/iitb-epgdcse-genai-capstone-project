import hmac
import logging
import os
from contextlib import asynccontextmanager

from fastmcp import FastMCP
from fastmcp.server.auth import AccessToken, TokenVerifier
from pydantic import JsonValue
from starlette.responses import JSONResponse

from capstone.core.config import load_settings, require_env
from capstone.core.runtime import services
from capstone.modules.cve_intelligence.fixtures import seed_example
from capstone.modules.cve_intelligence.intake import CVEId
from capstone.modules.cve_intelligence.services.mcp_tools import DOMAIN_SERVERS
from capstone.modules.deliberation.models.decision import DecisionPayload, Option
from capstone.modules.tools.models.tools import ToolResult

logger = logging.getLogger("uvicorn.error")


class ServiceVerifier(TokenVerifier):
    def __init__(self, action: bool):
        self.action = action
        super().__init__(required_scopes=["action" if action else "read"])

    async def verify_token(self, token: str) -> AccessToken | None:
        expected = require_env("CAPSTONE_ACTION_TOKEN" if self.action else "CAPSTONE_READ_TOKEN")
        if not hmac.compare_digest(token, expected):
            return None
        return AccessToken(
            token=token,
            client_id="action" if self.action else "read",
            scopes=["action" if self.action else "read"],
        )


def build_server(
    name: str,
    transport: str = "stdio",
    tool_services=None,
    *,
    demo: bool = False,
) -> FastMCP:
    if demo and name not in DOMAIN_SERVERS:
        raise ValueError("Demo mode is limited to the three CVE MCP servers.")
    state = {}

    @asynccontextmanager
    async def lifespan(server):
        if tool_services is not None:
            state["service"] = tool_services
            yield
        else:
            if transport == "http" and not demo:
                require_env(
                    "CAPSTONE_ACTION_TOKEN" if name == "decisions" else "CAPSTONE_READ_TOKEN"
                )
            async with services(
                load_settings(),
                action=name == "decisions",
                records=name == "records",
                memory=demo,
                fixtures=demo,
            ) as service:
                if demo:
                    await seed_example(service, "demo")
                state["service"] = service
                yield

    server = FastMCP(
        name=f"capstone-{name}",
        lifespan=lifespan,
        auth=ServiceVerifier(name == "decisions") if transport == "http" and not demo else None,
    )

    @server.custom_route("/health", methods=["GET"])
    async def health(request):
        return JSONResponse({"status": "ok"})

    async def call(tool: str, arguments: dict) -> ToolResult:
        result = await state["service"].call(
            tool, arguments, "demo" if demo else os.environ.get("CAPSTONE_TENANT_ID", "local")
        )
        summary = (
            result.error.code
            if result.error
            else (
                [
                    item.get("status")
                    for item in result.data
                    if isinstance(item, dict) and "status" in item
                ]
                if isinstance(result.data, list)
                else "ok"
            )
        )
        logger.info("MCP tool=%s demo=%s result=%s", tool, demo, summary)
        return result

    if name == DOMAIN_SERVERS[0]:

        @server.tool(annotations={"readOnlyHint": True})
        async def lookup(cve_id: CVEId) -> ToolResult:
            """Read a CVE record and its cited advisory passages by exact identifier."""
            return await call("cve.lookup", {"cve_id": cve_id})

        @server.tool(annotations={"readOnlyHint": True})
        async def search_advisories(cve_id: CVEId, query: str, limit: int = 5) -> ToolResult:
            """Find advisory passages for this CVE. Results include citation IDs."""
            return await call(
                "cve.search_advisories", {"cve_id": cve_id, "query": query, "limit": limit}
            )

        if not demo:

            @server.tool(annotations={"readOnlyHint": True})
            async def find_references(cve_id: CVEId) -> ToolResult:
                """Discover official references to verify for this CVE."""
                return await call("cve.find_references", {"cve_id": cve_id})

    elif name == DOMAIN_SERVERS[1]:

        @server.tool(annotations={"readOnlyHint": True})
        async def read_case(case_id: str) -> ToolResult:
            """Read user-supplied inventory, configuration and constraints for a case."""
            return await call("evidence.read_case", {"case_id": case_id})

        @server.tool(annotations={"readOnlyHint": True})
        async def search(case_id: str, query: str, limit: int = 5) -> ToolResult:
            """Find approved passages scoped to this case."""
            return await call(
                "evidence.search", {"case_id": case_id, "query": query, "limit": limit}
            )

        @server.tool(annotations={"readOnlyHint": True})
        async def get_passage(case_id: str, passage_id: str) -> ToolResult:
            """Resolve a citation within this case or its public CVE."""
            return await call(
                "evidence.get_passage", {"case_id": case_id, "passage_id": passage_id}
            )

    elif name == DOMAIN_SERVERS[2]:

        @server.tool(annotations={"readOnlyHint": True})
        async def check_rollouts(case_id: str, options: list[Option]) -> ToolResult:
            """Check rollout options against stored case constraints."""
            return await call(
                "assurance.check_rollouts",
                {
                    "case_id": case_id,
                    "options": [option.model_dump(mode="json") for option in options],
                },
            )

    elif name == "knowledge":

        @server.tool(annotations={"readOnlyHint": True})
        async def read_file(root_id: str, path: str) -> ToolResult:
            """Read one file within a configured root. No absolute or hidden paths."""
            return await call("knowledge.read_file", {"root_id": root_id, "path": path})

        @server.tool(annotations={"readOnlyHint": True})
        async def search(query: str, limit: int = 5) -> ToolResult:
            """Return tenant-scoped passages with stable IDs and source metadata."""
            return await call("knowledge.search", {"query": query, "limit": limit})

        @server.tool(annotations={"readOnlyHint": True})
        async def get_passage(passage_id: str) -> ToolResult:
            """Read an authoritative passage within the server tenant."""
            return await call("knowledge.get_passage", {"passage_id": passage_id})
    elif name == "records":

        @server.tool(annotations={"readOnlyHint": True})
        async def query(
            query_name: str,
            parameters: dict[str, JsonValue] | None = None,
            limit: int = 20,
        ) -> ToolResult:
            """Run a configured named query in a read-only, bounded transaction."""
            return await call(
                "records.query",
                {"query_name": query_name, "parameters": parameters or {}, "limit": limit},
            )
    elif name == "policy":

        @server.tool(annotations={"readOnlyHint": True})
        async def check(options: list[Option]) -> ToolResult:
            """Evaluate configured rules in code. Missing facts never pass."""
            return await call(
                "policy.check", {"options": [option.model_dump(mode="json") for option in options]}
            )

        @server.tool(annotations={"readOnlyHint": True})
        async def calculate(amount: str, quantity: str, currency: str, period: str) -> ToolResult:
            """Multiply decimal values with explicit currency and period."""
            return await call(
                "policy.calculate",
                {"amount": amount, "quantity": quantity, "currency": currency, "period": period},
            )
    elif name == "decisions":

        @server.tool(annotations={"readOnlyHint": False, "idempotentHint": True})
        async def record_decision(payload: DecisionPayload, approval_token: str) -> ToolResult:
            """Write only a current, validated, hash-bound human-approved decision."""
            return await call(
                "decisions.record",
                {"payload": payload.model_dump(mode="json"), "approval_token": approval_token},
            )
    else:
        raise ValueError(f"Unknown MCP server: {name}")
    return server
