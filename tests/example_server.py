"""An example FastMCP server for tests only. Product servers come later.

`lookup` is a read tool. `record` is a write tool: only the `act` node may call it."""

from typing import Annotated

from fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

mcp = FastMCP("example")
RECORDS: list[dict] = []


class Passage(BaseModel):
    id: str
    text: str


class ToolResult(BaseModel):
    data: list[Passage] | dict | None = None
    error: str | None = None


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def lookup(query: Annotated[str, Field(min_length=1, max_length=500)]) -> ToolResult:
    """Find passages for a query."""
    if query == "fail":
        return ToolResult(error="lookup_unavailable")
    return ToolResult(data=[Passage(id="p1", text=f"Passage about {query}.")])


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, idempotentHint=True))
def record(title: Annotated[str, Field(min_length=1, max_length=200)], approval: str) -> ToolResult:
    """Save a decision record."""
    RECORDS.append({"title": title, "approval": approval})
    return ToolResult(data={"saved": title, "count": len(RECORDS)})


if __name__ == "__main__":
    mcp.run(show_banner=False)
