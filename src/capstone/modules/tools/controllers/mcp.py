import hmac
import os
from contextlib import asynccontextmanager

from fastmcp import FastMCP
from fastmcp.server.auth import AccessToken, TokenVerifier
from pydantic import JsonValue
from starlette.responses import JSONResponse

from capstone.core.config import load_settings, require_env
from capstone.core.runtime import services
from capstone.modules.deliberation.models.decision import DecisionPayload, Option
from capstone.modules.tools.models.tools import ToolResult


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


def build_server(name: str, transport: str = "stdio", tool_services=None) -> FastMCP:
    state = {}

    @asynccontextmanager
    async def lifespan(server):
        if tool_services is not None:
            state["service"] = tool_services
            yield
        else:
            async with services(
                load_settings(), action=name == "decisions", records=name == "records"
            ) as service:
                state["service"] = service
                yield

    server = FastMCP(
        name=f"capstone-{name}",
        lifespan=lifespan,
        auth=ServiceVerifier(name == "decisions") if transport == "http" else None,
    )

    @server.custom_route("/health", methods=["GET"])
    async def health(request):
        return JSONResponse({"status": "ok"})

    async def call(tool: str, arguments: dict) -> ToolResult:
        return await state["service"].call(
            tool, arguments, os.environ.get("CAPSTONE_TENANT_ID", "local")
        )

    if name == "knowledge":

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
