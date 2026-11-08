from uuid import UUID

from fastmcp import Client, FastMCP
from pydantic import ValidationError

from cve_response.mcp.server import CaseInputResult, FixtureCveResult


class LocalEvidenceClient:
    def __init__(self, server: FastMCP) -> None:
        self.server = server

    async def read_case_input(self, case_id: UUID) -> CaseInputResult:
        async with Client(self.server) as client:
            result = await client.call_tool("read_case_input", {"case_id": str(case_id)})
        try:
            return CaseInputResult.model_validate(result.structured_content)
        except ValidationError as error:
            raise ValueError("MCP case tool returned invalid data") from error

    async def lookup_cve_fixture(self, cve_id: str) -> FixtureCveResult:
        async with Client(self.server) as client:
            result = await client.call_tool("lookup_cve_fixture", {"cve_id": cve_id})
        try:
            return FixtureCveResult.model_validate(result.structured_content)
        except ValidationError as error:
            raise ValueError("MCP fixture tool returned invalid data") from error
