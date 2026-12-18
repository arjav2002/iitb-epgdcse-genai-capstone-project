"""`Supervisor` (C2): a supervisor and its specialists, in the same plan -> work ->
critique loop as C1.

START -> guard_input -> remember [-> summarize] -> plan -> work -> critique -> policy ->
guard_output -> review -> act -> episode -> END

- `work`: the supervisor calls the specialists as tools, with a typed hand-off (the documented
  subagents pattern). It answers with citations.
- A close (`{"close": true}`) goes from START to `reflect`, then to `memory_review`."""

import json

from langchain_core.tools import BaseTool, StructuredTool
from langgraph.graph import END, START, StateGraph

from capstone import citations
from capstone.graph import RETRY, Models, ask, parts
from capstone.schemas import Critique, Handoff, InputState, Plan, Report, Result, State
from capstone.settings import Evidence, Settings
from capstone.tools import SUBAGENT, agent_tools
from capstone.workflow import Workflow


def specialist(name: str, description: str, agent, keys: Evidence | None = None) -> BaseTool:
    """The documented subagents pattern: a specialist is a tool of the supervisor.

    The report goes to the supervisor. The passages that the specialist's tools returned go in
    the tool artifact, which the model does not see, so the citation check can use them."""

    async def call(task: str) -> tuple[str, dict]:
        report, messages = await ask(agent, Handoff(task=task).model_dump_json())
        seen = citations.from_messages(messages, keys or Evidence())
        # Give the supervisor the exact ids AND the exact citations to copy, so it
        # reuses them verbatim instead of citing this agent's name or paraphrasing.
        enriched = {
            **report,
            "usable_passage_ids": sorted(seen),
            "usable_citations": report.get("citations", []),
        }
        return json.dumps(enriched), {citations.ARTIFACT: seen}

    return StructuredTool.from_function(
        coroutine=call,
        name=name,
        description=description,
        args_schema=Handoff,
        response_format="content_and_artifact",
        metadata={"readOnlyHint": True, SUBAGENT: True},
    )


class Supervisor(Workflow):
    def agent_prompts(self) -> dict[str, str]:
        return {
            "planner": self.prompts["plan"],
            "supervisor": self.prompts["supervisor"],
            "critic": self.prompts["critic"],
        } | {n: a.prompt for n, a in self.agents.items()}

    def build(self, settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
        p = parts(self, settings, models, tools)
        planner = p.agent("planner", [], Plan, f"\n\nAgents:\n{p.roster}{p.actions}")
        specialists = [
            specialist(
                n, a.description, p.agent(n, agent_tools(tools, list(a.tools)), Report), p.keys
            )
            for n, a in self.agents.items()
        ]
        boss = p.agent("supervisor", specialists, Result, f"\n\nAgents:\n{p.roster}{p.actions}")
        critic = p.agent("critic", [], Critique)
        graph = StateGraph(State, input_schema=InputState)
        graph.add_node("guard_input", p.guard_input)
        graph.add_node("remember", p.remember)
        graph.add_node("plan", p.plan_node(planner), retry_policy=RETRY)
        graph.add_node("work", p.work_node(boss), retry_policy=RETRY)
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
