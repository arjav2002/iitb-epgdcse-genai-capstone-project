"""C0: a fixed workflow with one model call. There is no planner, critic, or tool for the model.

START -> guard_input -> remember -> answer -> policy -> guard_output -> review -> act -> episode
-> END

`answer` first calls the read tools of the input's `case_tools`, in code. Each result is one
`### case:<tool>` block of JSON. Then one agent (the `fixed` prompt), with no tools and no
history, gets the request and these blocks as one text. Its citations name the blocks.

`answer` makes exactly one model call. It has no retry of any kind: no citation retry, no node
retry, and no second try for an answer that does not fit the schema. Set
`models.max_retries: 0` and `budget.model_calls: 1` to also stop the HTTP retries. The policy
node blocks invalid citations; it does not ask again.

The other nodes are code, the same as in C1 and C2: the guardrails, the policy gate, the human
review, and the approved write (`capstone.graph`)."""

import json

from langchain_core.tools import BaseTool
from langgraph.graph import StateGraph

from capstone import policies
from capstone.graph import Models, ask, base, parts
from capstone.schemas import Result, State
from capstone.settings import Settings
from capstone.tools import is_write


async def case_data(tools: list[BaseTool], calls: list[dict]) -> dict[str, str]:
    """Passage ID -> the JSON output of each read tool call. A failed call is case data too."""
    by_name, data = {t.name: t for t in tools}, {}
    for call in calls:
        name = str(call.get("tool", ""))
        pid = f"case:{name}" if f"case:{name}" not in data else f"case:{name}#{len(data) + 1}"
        tool = by_name.get(name)
        if tool is None or is_write(tool):
            output = {"error": "not a read tool"}
        else:
            try:
                output = policies.payload(await tool.ainvoke(call.get("args") or {}))
            except Exception as error:  # noqa: BLE001
                output = {"error": type(error).__name__}
        data[pid] = json.dumps(output, indent=1, default=str)
    return data


def build(settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
    p = parts(settings, models, tools)
    model = p.agent("fixed", [], Result, p.actions, memory_tools=False, fix_output=False)

    async def answer(state: State):
        data = await case_data(tools, state.get("case_tools") or [])
        blocks = "".join(f"\n\n### {pid}\n{text}" for pid, text in data.items())
        result, messages = await ask(model, state["request"] + blocks)
        # The input keeps `case_tools` on the thread; clear it, so a later request without
        # case tools gets no old case data.
        return {"result": result, "messages": messages, "evidence": data, "case_tools": []}

    graph = base(p)
    graph.add_node("answer", answer)
    graph.add_edge("remember", "answer")
    graph.add_edge("answer", "policy")
    return graph
