"""C0: a fixed workflow with one model call. There is no planner, critic, or tool for the model.

START -> guard_input -> remember -> case_data -> answer -> policy -> guard_output -> review ->
act -> episode -> END

`case_data` is code: it calls the read tools of the input's `case_tools` (`capstone.dossier`).
`answer` is one agent (the `fixed` prompt) with no tools and no history. It gets the request
and the case data as one text. Its citations name the `### case:<tool>` blocks of that text.

`answer` makes exactly one model call. It has no retry of any kind: no citation retry, no node
retry, and no second try for an answer that does not fit the schema. Set
`models.max_retries: 0` and `budget.model_calls: 1` to also stop the HTTP retries. The policy
step blocks invalid citations; it does not ask again.

The other nodes are code, the same as in C1 and C2: the guardrails, the policy gate, the human
review, and the approved write (`capstone.graph`)."""

from langchain_core.tools import BaseTool
from langgraph.graph import StateGraph

from capstone import dossier
from capstone.graph import Models, ask, base, parts
from capstone.schemas import Result, State
from capstone.settings import Settings


def build(settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
    p = parts(settings, models, tools)
    model = p.agent("fixed", [], Result, p.actions, memory_tools=False, fix_output=False)

    async def case_data(state: State):
        # The input keeps `case_tools` on the thread; clear it, so a later request without
        # case tools gets no old case data.
        data = await dossier.case_data(tools, state.get("case_tools") or [])
        return {"case_data": data, "evidence": data, "case_tools": []}

    async def answer(state: State):
        text = dossier.text(state["request"], state.get("case_data", {}))
        result, messages = await ask(model, text)
        return {"result": result, "messages": messages}

    graph = base(p)
    graph.add_node("case_data", case_data)
    graph.add_node("answer", answer)
    graph.add_edge("remember", "case_data")
    graph.add_edge("case_data", "answer")
    graph.add_edge("answer", "policy")
    return graph
