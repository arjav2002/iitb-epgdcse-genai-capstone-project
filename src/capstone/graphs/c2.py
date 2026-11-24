"""C2: a team of specialists, in the same plan -> work -> critique loop as C1. Two variants:

- `supervisor` (`graph: team`): the supervisor calls the specialists as tools, with a typed
  hand-off (the documented subagents pattern). It answers with citations.
- `pipeline` (`graph: pipeline`): the `fixed` tools run once, then fixed stages of specialists
  (the agents of one stage at the same time, each stage with the reports of the earlier ones).
  Then a decider with no tools answers.

START -> guard_input -> remember [-> summarize] -> plan -> work -> critique -> policy ->
guard_output -> review -> act -> episode -> END"""

import asyncio
import json

from langchain_core.tools import BaseTool, StructuredTool
from langgraph.graph import StateGraph

from capstone import citations
from capstone.graph import (
    RETRY,
    GraphError,
    Models,
    ask,
    base,
    history_then,
    parts,
    section,
    thread,
)
from capstone.logs import get_logger
from capstone.schemas import Critique, Handoff, Plan, Report, Result, State
from capstone.settings import Evidence, Settings
from capstone.tools import agent_tools

log = get_logger("capstone.graph")


def specialist(name: str, description: str, agent, keys: Evidence | None = None) -> BaseTool:
    """The documented subagents pattern: a specialist is a tool of the supervisor.

    The report goes to the supervisor. The passages that the specialist's tools returned go in
    the tool artifact, which the model does not see, so the citation check can use them."""

    async def call(task: str, context: str = "") -> tuple[str, dict]:
        report, messages = await ask(agent, Handoff(task=task, context=context).model_dump_json())
        seen = citations.from_messages(messages, keys or Evidence())
        return json.dumps(report), {citations.ARTIFACT: seen}

    return StructuredTool.from_function(
        coroutine=call,
        name=name,
        description=description,
        args_schema=Handoff,
        response_format="content_and_artifact",
        metadata={"readOnlyHint": True},
    )


def team_loop(p, work) -> StateGraph:
    planner = p.agent("planner", [], Plan, f"\n\nAgents:\n{p.roster}{p.actions}")
    critic = p.agent("critic", [], Critique)
    graph = base(p)
    graph.add_node("plan", p.plan_node(planner), retry_policy=RETRY)
    graph.add_node("work", work, retry_policy=RETRY)
    graph.add_node("critique", p.critique_node(critic), retry_policy=RETRY)
    history_then(graph, p, "plan")
    graph.add_edge("plan", "work")
    graph.add_conditional_edges("work", p.after_work)
    graph.add_conditional_edges("critique", p.after_critique)
    return graph


def supervisor(settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
    p = parts(settings, models, tools)
    specialists = [
        specialist(n, a.description, p.agent(n, agent_tools(tools, list(a.tools)), Report), p.keys)
        for n, a in p.crew.agents.items()
    ]
    boss = p.agent("supervisor", specialists, Result, f"\n\nAgents:\n{p.roster}{p.actions}")
    return team_loop(p, p.work_node(boss))


def pipeline(settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
    p = parts(settings, models, tools)
    stages = settings.pipeline.stages
    agents = {}
    for name in dict.fromkeys(n for stage in stages for n in stage):
        if name not in p.crew.agents:
            raise GraphError(f"pipeline agent {name} is not in the team")
        own = agent_tools(tools, list(p.crew.agents[name].tools))
        agents[name] = p.agent(name, own, Report)
    decider = p.agent("pipeline", [], Result, f"\n\nAgents:\n{p.roster}{p.actions}")

    async def fixed_evidence(request: str) -> dict:
        evidence = {}
        for name in settings.fixed.tools:
            try:
                tool = p.by_name[name]
                evidence[name] = await tool.ainvoke({settings.fixed.query_argument: request})
            except Exception as error:  # noqa: BLE001 - the error is recorded as evidence
                log.warning(
                    "fixed_tool_failed", thread_id=thread(), tool=name, error=type(error).__name__
                )
                evidence[name] = {"error": type(error).__name__}
        return evidence

    async def run_stages(task: str, context: str) -> tuple[dict, dict]:
        """A failed agent gives an error report, and the others go on."""
        reports, seen = {}, {}
        for stage in stages:
            handoff = json.dumps(
                {"task": task, "context": context + section("Earlier reports", reports)}
            )
            outs = await asyncio.gather(
                *(ask(agents[n], handoff) for n in stage), return_exceptions=True
            )
            for name, out in zip(stage, outs, strict=True):
                if isinstance(out, BaseException):
                    if not isinstance(out, Exception):
                        raise out
                    log.warning(
                        "stage_agent_failed",
                        thread_id=thread(),
                        agent=name,
                        error=type(out).__name__,
                    )
                    reports[name] = {"error": type(out).__name__}
                    continue
                reports[name], messages = out
                seen |= citations.from_messages(messages, p.keys)
            log.info("stage", thread_id=thread(), agents=list(stage))
        return reports, seen

    async def before(state: State, content: str) -> tuple[str, dict]:
        added, evidence = "", {}
        if settings.fixed.tools:
            fixed = await fixed_evidence(state["request"])
            added = section("Evidence", fixed)
            evidence = citations.passages(fixed, p.keys)
        reports, seen = await run_stages(state["request"], content + added)
        return added + section("Reports", reports), evidence | seen

    return team_loop(p, p.work_node(decider, before))
