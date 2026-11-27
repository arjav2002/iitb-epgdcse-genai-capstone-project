"""C1: one agent with all the tools of the team, in a plan -> work -> critique loop.

START -> guard_input -> remember [-> summarize] -> plan -> work -> critique -> policy ->
guard_output -> review -> act -> episode -> END

- `plan`: the planner (no tools) writes the plan. It sees one agent, `single`, and its tool
  names, not the team roster: C1 has no specialists.
- `work`: the agent (the `single` prompt) calls the read tools, and answers with citations.
  It goes back to `plan` when a tool result contradicts the plan (bounded).
- `critique`: the critic (no tools) sends the answer back to `work` while it has objections
  (bounded). With `features.critic` off, `work` goes to `policy`.
- A close (`{"close": true}`) goes from START to `reflect`, then to `memory_review`."""

from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph

from capstone.graph import RETRY, Models, parts
from capstone.schemas import Critique, InputState, Plan, Result, State
from capstone.settings import Settings
from capstone.tools import agent_tools


def build(settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
    p = parts(settings, models, tools)
    work_tools = agent_tools(tools, p.crew.tools())
    names = ", ".join(t.name for t in work_tools)
    agents = f"\n\nAgents:\n- single: the only agent. Its tools: {names}"
    planner = p.agent("planner", [], Plan, agents + p.actions, memory_tools=False)
    worker = p.agent("single", work_tools, Result, p.actions)
    critic = p.agent("critic", [], Critique)

    graph = StateGraph(State, input_schema=InputState)
    graph.add_node("guard_input", p.guard_input)
    graph.add_node("remember", p.remember)
    graph.add_node("plan", p.plan_node(planner), retry_policy=RETRY)
    graph.add_node("work", p.work_node(worker), retry_policy=RETRY)
    graph.add_node("critique", p.critique_node(critic), retry_policy=RETRY)
    graph.add_node("policy", p.policy)
    graph.add_node("guard_output", p.guard_output, retry_policy=RETRY)
    graph.add_node("review", p.review)
    graph.add_node("act", p.act)
    graph.add_node("episode", p.episode)
    graph.add_node("reflect", p.reflect)
    graph.add_node("memory_review", p.memory_review)

    graph.add_conditional_edges(START, p.start)
    graph.add_conditional_edges("guard_input", p.stop_or("remember"), ["remember", END])
    if settings.memory.summarize:
        graph.add_node("summarize", p.summarize)
        graph.add_edge("remember", "summarize")
        graph.add_edge("summarize", "plan")
    else:
        graph.add_edge("remember", "plan")
    graph.add_edge("plan", "work")
    graph.add_conditional_edges("work", p.after_work)
    graph.add_conditional_edges("critique", p.after_critique)
    graph.add_conditional_edges("policy", p.after_policy)
    graph.add_conditional_edges("guard_output", p.after_guard_output)
    graph.add_edge("act", "episode")
    graph.add_edge("episode", END)
    graph.add_conditional_edges("reflect", p.after_reflect)
    return graph
