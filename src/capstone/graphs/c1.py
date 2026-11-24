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

from capstone.graph import RETRY, Models, base, history_then, parts
from capstone.schemas import Critique, Plan, Result
from capstone.settings import Settings
from capstone.tools import agent_tools


def build(settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
    p = parts(settings, models, tools)
    planner = p.agent("planner", [], Plan, f"\n\nAgents:\n{p.roster}{p.actions}")
    worker = p.agent("single", agent_tools(tools, p.crew.tools()), Result, p.actions)
    critic = p.agent("critic", [], Critique)

    graph = base(p)
    graph.add_node("plan", p.plan_node(planner), retry_policy=RETRY)
    graph.add_node("work", p.work_node(worker), retry_policy=RETRY)
    graph.add_node("critique", p.critique_node(critic), retry_policy=RETRY)
    history_then(graph, p, "plan")
    graph.add_edge("plan", "work")
    graph.add_conditional_edges("work", p.after_work)
    graph.add_conditional_edges("critique", p.after_critique)
    return graph
