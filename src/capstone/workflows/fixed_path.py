"""`FixedPath` (C0): a fixed path with one model call. There is no planner, critic, or tool for
the model.

START -> guard_input -> answer -> policy -> guard_output -> review -> act -> episode -> END

C0 has no `remember` node: its agent has no memory tools and reads no session facts, so a
copy of the general facts would have no reader.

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
from langgraph.graph import END, START, StateGraph

from capstone import activity, guardrails, policies
from capstone.graph import RETRY, Models, ask, parts
from capstone.logs import get_logger
from capstone.schemas import InputState, Result, State
from capstone.settings import Settings
from capstone.tools import UNTRUSTED, is_write
from capstone.workflow import Workflow

log = get_logger("capstone.graph")


async def case_data(
    tools: list[BaseTool], calls: list[dict], allowed: list[str], limit: int
) -> dict[str, str]:
    """Passage ID -> the JSON output of each read tool call. A failed call is case data too.
    Only the read tools of the workflow (`allowed`) run, as in C1 and C2, and each tool runs at
    most `limit` times (`budget.tool_calls`)."""
    by_name, data, runs = {t.name: t for t in tools if t.name in allowed}, {}, {}
    for call in calls:
        name = str(call.get("tool", ""))
        pid = f"case:{name}" if f"case:{name}" not in data else f"case:{name}#{len(data) + 1}"
        tool = by_name.get(name)
        runs[name] = runs.get(name, 0) + 1
        activity.emit("tool_call", name=name, id=pid, args=call.get("args") or {})
        if tool is None or is_write(tool):
            output = {"error": "not a read tool"}
        elif runs[name] > limit:
            output = {"error": "tool_call_budget_spent"}
        else:
            try:
                output = policies.payload(await tool.ainvoke(call.get("args") or {}))
            except Exception as error:  # noqa: BLE001
                output = {"error": type(error).__name__}
        activity.emit(
            "tool_result",
            name=name,
            id=pid,
            status="error" if isinstance(output, dict) and output.get("error") else "success",
            content=activity.text(output, 1200),
        )
        data[pid] = guardrails.scrub(json.dumps(output, indent=1, default=str))
    return data


def marked(pid: str, text: str) -> str:
    """The `untrusted_data` line after a case block with instruction-like text, as C1 and C2
    add it to such a tool result. The evidence keeps the block without the line."""
    if not guardrails.INJECTION.search(guardrails.normal(text)):
        return ""
    log.warning("tool_output_instruction_like", agent="fixed", tool=pid)
    return f"\n{UNTRUSTED}"


class FixedPath(Workflow):
    def agent_prompts(self) -> dict[str, str]:
        return {"fixed": self.prompts["fixed"]}

    def build(self, settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
        p = parts(self, settings, models, tools)
        model = p.agent("fixed", [], Result, p.actions, fix_output=False)

        async def answer(state: State):
            data = await case_data(
                tools, state.get("case_tools") or [], self.tools(), settings.budget.tool_calls
            )
            blocks = "".join(
                f"\n\n### {pid}\n{text}{marked(pid, text)}" for pid, text in data.items()
            )
            result, messages = await ask(model, state["request"] + blocks)
            # The input keeps `case_tools` on the thread; clear it, so a later request without
            # case tools gets no old case data.
            return {"result": result, "messages": messages, "evidence": data, "case_tools": []}

        graph = StateGraph(State, input_schema=InputState)
        graph.add_node("guard_input", p.guard_input)
        graph.add_node("answer", answer)
        graph.add_node("policy", p.policy)
        graph.add_node("guard_output", p.guard_output, retry_policy=RETRY)
        graph.add_node("review", p.review)
        graph.add_node("act", p.act)
        graph.add_node("episode", p.episode)
        graph.add_node("reflect", p.reflect)
        graph.add_node("memory_review", p.memory_review)

        graph.add_conditional_edges(START, p.start)
        graph.add_conditional_edges("guard_input", p.stop_or("answer"), ["answer", END])
        graph.add_edge("answer", "policy")
        graph.add_conditional_edges("policy", p.after_policy)
        graph.add_conditional_edges("guard_output", p.after_guard_output)
        graph.add_edge("act", "episode")
        graph.add_edge("episode", END)
        graph.add_conditional_edges("reflect", p.after_reflect)
        return graph
