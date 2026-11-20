import os
import sys

import httpx
from langchain_mcp_adapters.client import MultiServerMCPClient
from mcp.shared.exceptions import McpError

from capstone.core.config import require_env
from capstone.core.security import DomainError
from capstone.modules.tools.models.tools import ToolResult, ToolSpec


class MCPTransport:
    def __init__(self, transport: str):
        self.transport = transport

    async def call(self, spec: ToolSpec, arguments: dict) -> ToolResult:
        failures = (httpx.HTTPError, McpError, OSError, TimeoutError)
        try:
            return await self._call(spec, arguments)
        except failures as error:
            raise DomainError(
                "MCP_UNAVAILABLE", f"The {spec.server} connection failed.", retryable=True
            ) from error
        except ExceptionGroup as error:
            _, unknown = error.split(failures)
            if unknown is not None:
                raise
            raise DomainError(
                "MCP_UNAVAILABLE", f"The {spec.server} connection failed.", retryable=True
            ) from error

    async def _call(self, spec: ToolSpec, arguments: dict) -> ToolResult:
        action = spec.server == "decisions"
        token = require_env("CAPSTONE_ACTION_TOKEN" if action else "CAPSTONE_READ_TOKEN")
        if self.transport == "http":
            env_suffix = spec.server.replace("-", "_").upper()
            connection = {
                "transport": "http",
                "url": require_env(f"CAPSTONE_MCP_{env_suffix}_URL"),
                "headers": {"Authorization": f"Bearer {token}"},
            }
        else:
            names = [
                "PATH",
                "SYSTEMROOT",
                "TEMP",
                "TMP",
                "HOME",
                "USERPROFILE",
                "CAPSTONE_CONFIG",
                "CAPSTONE_DATABASE_URL",
                "CAPSTONE_RECORDS_DATABASE_URL",
                "CAPSTONE_TENANT_ID",
                "CAPSTONE_MODEL_KEY",
                "CAPSTONE_MODEL_URL",
                "CAPSTONE_READ_TOKEN",
                "CAPSTONE_LIVE_CVE_SOURCES",
                "TAVILY_API_KEY",
                "OPENROUTER_API_KEY",
                "OPENROUTER_EMBEDDING_MODEL",
                "OPENROUTER_EMBEDDING_MODE",
            ]
            if action:
                names += ["CAPSTONE_ACTION_TOKEN", "CAPSTONE_APPROVAL_SECRET"]
            connection = {
                "transport": "stdio",
                "command": sys.executable,
                "args": ["-m", "capstone.cli", "mcp", spec.server, "--transport", "stdio"],
                "env": {name: os.environ[name] for name in names if name in os.environ},
            }
        client = MultiServerMCPClient({spec.server: connection})
        async with client.session(spec.server) as session:
            result = await session.call_tool(spec.name, arguments)
            if result.isError:
                raise DomainError("MCP_FAILED", f"The {spec.server} server rejected the request.")
            structured = result.structuredContent
            if structured is None:
                raise DomainError("MCP_CONTRACT", "The tool did not return a structured result.")
            return ToolResult.model_validate(structured)
