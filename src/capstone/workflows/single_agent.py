"""`SingleAgent` (C1): one agent with all the tools of the workflow. It has no planner, no
critic, and no specialists: the instructor guide's single-agent baseline.

START -> guard_input -> remember [-> summarize] -> work -> policy -> guard_output -> review ->
act -> episode -> END

- `work`: the agent (the `single` prompt) calls the read tools, and answers with citations.
- A close (`{"close": true}`) goes from START to `reflect`, then to `memory_review`."""

from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph

from capstone.graph import RETRY, Models, parts
from capstone.schemas import InputState, Result, State
from capstone.settings import Settings
from capstone.tools import agent_tools
from capstone.workflow import Workflow


class SingleAgent(Workflow):
    def agent_prompts(self) -> dict[str, str]:
        return {"single": self.prompts["single"]}

    def build(self, settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
        p = parts(self, settings, models, tools)
        worker = p.agent(
            "single",
            agent_tools(tools, self.tools()),
            Result,
            p.actions,
            skills=self.skills,
        )

        graph = StateGraph(State, input_schema=InputState)
        graph.add_node("guard_input", p.guard_input)
        graph.add_node("remember", p.remember)
        graph.add_node("work", p.work_node(worker), retry_policy=RETRY)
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
            graph.add_edge("summarize", "work")
        else:
            graph.add_edge("remember", "work")
        graph.add_edge("work", "policy")
        graph.add_conditional_edges("policy", p.after_policy)
        graph.add_conditional_edges("guard_output", p.after_guard_output)
        graph.add_edge("act", "episode")
        graph.add_edge("episode", END)
        graph.add_conditional_edges("reflect", p.after_reflect)
        return graph
