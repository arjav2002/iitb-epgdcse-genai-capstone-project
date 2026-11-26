"""C1: one agent with all the tools of the team, in a plan -> work -> critique loop.

START -> guard_input -> remember [-> summarize] -> plan -> work -> critique -> policy ->
guard_output -> review -> act -> episode -> END

- `plan`: the planner (no tools) writes the plan.
- `work`: the agent (the `single` prompt) calls the read tools, and answers with citations.
  It goes back to `plan` when a tool result contradicts the plan (bounded).
- `critique`: the critic (no tools) sends the answer back to `work` while it has objections
  (bounded). With `features.critic` off, `work` goes to `policy`."""

from langchain_core.tools import BaseTool
from langgraph.graph import StateGraph

from capstone.graph import Models, parts, work_loop
from capstone.schemas import Result
from capstone.settings import Settings
from capstone.tools import agent_tools


def build(settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
    p = parts(settings, models, tools)
    worker = p.agent("single", agent_tools(tools, p.crew.tools()), Result, p.actions)
    return work_loop(p, p.work_node(worker))
