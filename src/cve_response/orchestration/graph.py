from collections.abc import Awaitable, Callable
from typing import Literal
from uuid import UUID

from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from pydantic import BaseModel

from cve_response.modules.cases.schemas.case import CaseRead


class CaseState(BaseModel):
    case_id: UUID
    cve_id: str | None = None
    status: Literal["awaiting_evidence"] | None = None


def build_intake_graph(
    case_loader: Callable[[UUID], Awaitable[CaseRead]],
    checkpointer: AsyncPostgresSaver | None = None,
) -> CompiledStateGraph:
    async def load_case(state: CaseState) -> dict[str, str]:
        case = await case_loader(state.case_id)
        return {"cve_id": case.cve_id, "status": "awaiting_evidence"}

    graph = StateGraph(CaseState)
    graph.add_node("load_case", load_case)
    graph.add_edge(START, "load_case")
    graph.add_edge("load_case", END)
    return graph.compile(checkpointer=checkpointer)
