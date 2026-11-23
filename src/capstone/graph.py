"""The LangGraph graph. The shape of the graph is here, in code.

Agents and prompts are code too (`capstone.team`). The JSON settings choose the team, the
models, the MCP servers, the budgets, and the feature switches.

A run (one request): START -> guard_input -> remember [-> summarize] -> plan -> work ->
critique -> policy -> guard_output -> review -> act -> episode -> END

A close (input `{"close": true}`): START -> reflect [-> memory_review] -> END

Every agent has long-term memory (`capstone.memory`), through the `Recall` middleware:
- episodic: general episodes like the request are few-shot examples in its prompt;
- semantic: the facts of the session memory are in its prompt, and it has the LangMem tools
  to search, add, change, and delete them.
Prompts are code. The prompt optimizer only proposes changes, for a code review.

- `remember` starts the session memory once per thread: it copies general facts into the
  session's LangMem namespace.
- `summarize` (with `memory.summarize`) is LangMem's `SummarizationNode` over `messages`.
- `episode` ends each run that no guardrail blocked. LangMem's store manager corrects the
  session facts that the run contradicts, and LangMem's memory manager keeps the run as an
  `Episode` in the session.
- `reflect` is Reflexion when the session closes. LangMem's store manager edits draft copies
  of similar general facts and episodes, and each edit becomes a request for the general-memory
  tool. LangMem's prompt optimizer proposes prompt changes.
- `memory_review` asks for approval with `interrupt()` and a LangChain human-in-the-loop
  request. Only approved or edited requests are written; old versions go to the archive.
- `work` is C0 (fixed workflow), C1 (one agent with all tools), C2 (a supervisor that
  calls specialists as tools, with a typed hand-off), or `pipeline`: the `fixed` tools run once,
  then fixed stages of specialists (the agents of one stage at the same time, each stage with
  the reports of the earlier ones), then a decider without tools answers.
- `work` goes back to `plan` when a tool result contradicts the plan (bounded).
- `work` answers again when a citation names a passage that no tool returned, or a quote that
  is not in the passage (bounded). The policy step checks the citations again.
- `policy` runs the code rules (`policies`). They can call read tools. A violation blocks the
  run; a note goes to the reviewer with the action.
- `critique` sends the result back to `work` while it has objections (bounded).
- `review` pauses with `interrupt()`. An approval is valid only for the exact payload hash.
  An edit makes a new payload, which goes through the policy gate and review again.

Short-term memory is the documented LangGraph way: `messages` in the state, with
`add_messages`, kept by the checkpointer for each thread. Each request, the work step's tool
calls and replies, and each reviewed action (as a tool call and its `ToolMessage`) go in it.
The planner and the work step see it, trimmed with `trim_messages`. So a later run on the same
thread sees what an earlier approved write returned."""

import asyncio
import hashlib
import json
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from langchain.agents import create_agent
from langchain.agents.middleware import AgentMiddleware
from langchain.agents.structured_output import ToolStrategy
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import (
    AIMessage,
    AnyMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
    trim_messages,
)
from langchain_core.messages.utils import count_tokens_approximately
from langchain_core.tools import BaseTool, StructuredTool
from langgraph.config import get_config
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import Command, RetryPolicy, interrupt
from langmem.short_term import SummarizationNode

from capstone import citations, guardrails, memory, policies
from capstone import team as teams
from capstone.logs import get_logger
from capstone.schemas import (
    Action,
    Critique,
    Handoff,
    InputState,
    Plan,
    Report,
    Result,
    State,
)
from capstone.settings import Evidence, Settings
from capstone.tools import agent_tools, middleware, session_memory_tools

ACTIONS = ("actions",)
log = get_logger("capstone.graph")


def thread() -> str | None:
    return get_config().get("configurable", {}).get("thread_id")


def session() -> tuple[str, ...]:
    """The session memory namespace, from the same config key that the LangMem tools use."""
    return memory.session_namespace(thread())


def episodes() -> tuple[str, ...]:
    return memory.session_namespace(thread(), "episodic")


RECALL: ContextVar[dict] = ContextVar("capstone_recall", default={})
"""The long-term memory of the current node: examples and facts. A node sets
it before its agents run; the agents' `Recall` middleware reads it. A ContextVar reaches the
specialists too, which run inside the supervisor's tool calls."""


class Recall(AgentMiddleware):
    """Puts long-term memory in the agent's system prompt before each model call: matching
    episodes (episodic) and its session facts (semantic)."""

    def __init__(self, agent: str, prompt: str, suffix: str = ""):
        super().__init__()
        self.agent, self.prompt, self.suffix = agent, prompt, suffix

    def system(self) -> str:
        found = RECALL.get()
        return (
            self.prompt
            + self.suffix
            + section("Facts in your session memory", found.get("facts"))
            + section("Examples from earlier runs", found.get("examples"))
        )

    async def awrap_model_call(self, request, handler):
        return await handler(request.override(system_message=SystemMessage(self.system())))


def action_namespace(tenant: str | None) -> tuple[str, ...]:
    return (*ACTIONS, "tenant", tenant) if tenant else ACTIONS


@dataclass
class Models:
    default: BaseChatModel
    guard: BaseChatModel | None = None


class GraphError(RuntimeError):
    pass


def payload_hash(action: dict) -> str:
    canonical = json.dumps(action, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


async def ask(agent, content: str, history: list[AnyMessage] = ()) -> tuple[dict, list]:
    """The typed answer of one agent run, and the new messages of that run. The agent sees
    `history` and then `content`; `content` is not in the returned messages."""
    sent = [*history, HumanMessage(content)]
    out = await agent.ainvoke({"messages": sent})
    if "structured_response" not in out:
        raise GraphError("budget_used_before_a_typed_answer")
    return out["structured_response"].model_dump(), out["messages"][len(sent) :]


async def structured(agent, content: str, history: list[AnyMessage] = ()) -> dict:
    return (await ask(agent, content, history))[0]


def action_catalogue(tools: list[BaseTool]) -> str:
    """The write tools that a result may propose as its action, with their arguments. Agents
    never call these tools; a person approves each proposal, and then the action step calls it."""
    if not tools:
        return ""
    lines = [f"- {t.name}: {t.description}\n  arguments: {json.dumps(t.args)}" for t in tools]
    return section("Actions you may propose (a person approves each one)", "\n".join(lines))


def action_messages(action: dict, sha: str, reply, failed: bool) -> list[AnyMessage]:
    """A reviewed action as a tool call and its reply, the way a ReAct agent records one."""
    call_id = f"action-{sha[:16]}"
    call = {"name": action["tool"], "args": action["arguments"], "id": call_id, "type": "tool_call"}
    return [
        AIMessage("", tool_calls=[call]),
        ToolMessage(
            json.dumps(reply, default=str),
            tool_call_id=call_id,
            name=action["tool"],
            status="error" if failed else "success",
        ),
    ]


def section(title: str, value) -> str:
    if not value:
        return ""
    text = value if isinstance(value, str) else json.dumps(value, indent=1, default=str)
    return f"\n\n## {title}\n{text}"


def build(settings: Settings, models: Models, tools: list[BaseTool]) -> StateGraph:
    features, budget, keys = settings.features, settings.budget, settings.evidence
    crew = teams.load(settings.team)
    prompts = crew.prompts
    by_name = {t.name: t for t in tools}
    rules = policies.load(settings.policies)

    def tenant_of(state: State) -> str | None:
        return state.get("tenant") or None if settings.memory.tenants else None

    indexed = settings.memory.index is not None

    def history(state: State) -> list[AnyMessage]:
        if settings.memory.history_tokens <= 0:
            return []
        if settings.memory.summarize:
            return list(state.get("summarized_messages", []))
        return trim_messages(
            state.get("messages", []),
            max_tokens=settings.memory.history_tokens,
            strategy="last",
            token_counter=count_tokens_approximately,
            start_on="human",
        )

    remembering = session_memory_tools() if features.session_memory else []
    defaults = crew.agent_prompts(settings.graph)

    def agent(name: str, agent_tools_: list[BaseTool], output, suffix: str = ""):
        agent_tools_ = [*agent_tools_, *remembering]
        return create_agent(
            models.default,
            agent_tools_,
            system_prompt=defaults[name] + suffix,
            response_format=ToolStrategy(output),
            middleware=[
                Recall(name, defaults[name], suffix),
                *middleware(settings, name, agent_tools_),
            ],
            name=name,
        )

    roster = crew.roster()
    actions = action_catalogue([by_name[n] for n in settings.action_tools if n in by_name])
    planner = agent("planner", [], Plan, f"\n\nAgents:\n{roster}{actions}")
    critic = agent("critic", [], Critique)

    stage_agents = {}
    if settings.graph == "fixed":
        worker = agent("fixed", [], Result, actions)
    elif settings.graph == "pipeline":
        for name in dict.fromkeys(n for stage in settings.pipeline.stages for n in stage):
            if name not in crew.agents:
                raise GraphError(f"pipeline agent {name} is not in the team")
            a = crew.agents[name]
            stage_agents[name] = agent(name, agent_tools(tools, list(a.tools)), Report)
        worker = agent("pipeline", [], Result, f"\n\nAgents:\n{roster}{actions}")
    elif settings.graph == "single":
        worker = agent("single", agent_tools(tools, crew.tools()), Result, actions)
    else:
        specialists = [
            specialist(
                n,
                a.description,
                agent(n, agent_tools(tools, list(a.tools)), Report),
                keys,
            )
            for n, a in crew.agents.items()
        ]
        worker = agent("supervisor", specialists, Result, f"\n\nAgents:\n{roster}{actions}")

    async def recall(state: State, store) -> None:
        """Load the long-term memory for this node's agents (see `Recall`)."""
        found = {}
        if store is not None:
            tenant, playbook = tenant_of(state), settings.memory.playbook
            if features.episodic_memory:
                found["examples"] = await memory.examples(
                    store, playbook, tenant, state["request"], settings.memory.examples, indexed
                )
            if features.session_memory and (limit := settings.memory.facts_in_prompt) > 0:
                query = state["request"] if indexed else None
                facts = await memory.items(store, session(), query, limit)
                found["facts"] = [{"id": i.key, "fact": i.value["content"]} for i in facts]
        RECALL.set(found)

    async def guard_input(state: State):
        # A new request on a thread starts a new run; only `messages` and `evidence` carry over.
        if "session_tenant" in state and tenant_of(state) != state["session_tenant"]:
            log.warning("tenant_changed_in_session", thread_id=thread())
            return {"status": "blocked", "violations": ["tenant_changed_in_session"]}
        fresh = {
            "run_start": len(state.get("messages", [])),
            "plan": {},
            "replans": 0,
            "result": {},
            "critique": {},
            "rounds": 0,
            "violations": [],
            "policy_notes": [],
            "payload_sha256": "",
            "review": {},
            "action_result": None,
        }
        if not features.guardrails:
            return {
                **fresh,
                "status": "running",
                "guardrail_findings": [],
                "messages": [HumanMessage(state["request"])],
            }
        findings = await guardrails.check(models.guard, state["request"])
        if [f for f in findings if f != "secret"]:
            log.warning("guardrail_block", thread_id=thread(), stage="input", findings=findings)
            return {**fresh, "status": "blocked", "guardrail_findings": findings}
        request = guardrails.scrub(state["request"])
        return {
            **fresh,
            "status": "running",
            "guardrail_findings": findings,
            "request": request,
            "messages": [HumanMessage(request)],
        }

    async def remember(state: State, runtime: Runtime):
        """Start the session once per thread: fix its tenant (from the first request), register
        it for `forget_tenant`, and copy general facts into its session memory."""
        store, tenant = runtime.store, tenant_of(state)
        update = {}
        if "session_tenant" not in state:
            update["session_tenant"] = tenant
            if store is not None:
                await memory.register(store, tenant, thread())
        if not features.session_memory or store is None or "baseline" in state:
            return update
        facts = await memory.live(
            store,
            "semantic",
            tenant,
            settings.memory.playbook,
            query=state["request"] if indexed else None,
            limit=settings.memory.seed_facts,
        )
        baseline = await memory.seed(store, thread(), facts)
        log.info("session_memory_seeded", thread_id=thread(), facts=len(baseline))
        return {**update, "baseline": baseline}

    async def plan(state: State, runtime: Runtime):
        await recall(state, runtime.store)
        content = (
            state["request"]
            + section("Earlier plan", state.get("plan"))
            + section("A tool result contradicted it", state.get("result", {}).get("contradiction"))
        )
        replans = state.get("replans", 0) + (1 if state.get("plan") else 0)
        new_plan = await structured(planner, content, history(state))
        log.info("plan", thread_id=thread(), replan=replans, steps=len(new_plan["steps"]))
        return {
            "plan": new_plan,
            "replans": replans,
            "rounds": 0,
            "critique": {},
            "result": {},
        }

    async def work(state: State, runtime: Runtime):
        await recall(state, runtime.store)
        content = state["request"] + section("Plan", state["plan"])
        if state.get("critique", {}).get("objections"):
            content += section("Your earlier answer", state["result"])
            content += section("Objections to answer", state["critique"]["objections"])
        evidence = {}
        if settings.graph in ("fixed", "pipeline") and settings.fixed.tools:
            fixed = await fixed_evidence(state["request"])
            content += section("Evidence", fixed)
            evidence = citations.passages(fixed, keys)
        if settings.graph == "pipeline":
            reports, seen = await run_stages(state["request"], content)
            content += section("Reports", reports)
            evidence |= seen
        past = history(state)
        result, messages = await ask(worker, content, past)
        new = list(messages)
        evidence |= citations.from_messages(messages, keys)
        for _ in range(budget.citation_retries if features.citation_check else 0):
            seen = {**state.get("evidence", {}), **evidence}
            if not (invalid := citations.check(result["citations"], seen)):
                break
            log.warning("citation_invalid", thread_id=thread(), violations=invalid)
            feedback = citations.FEEDBACK.format(violations=", ".join(invalid))
            retry = content + section("Your earlier answer", result) + section("Fix", feedback)
            result, messages = await ask(worker, retry, past)
            new += messages
            evidence |= citations.from_messages(messages, keys)
        return {"result": result, "evidence": evidence, "messages": new}

    async def run_stages(task: str, context: str) -> tuple[dict, dict]:
        """The pipeline stages. A failed agent gives an error report, and the others go on."""
        reports, seen = {}, {}
        for stage in settings.pipeline.stages:
            handoff = json.dumps(
                {"task": task, "context": context + section("Earlier reports", reports)}
            )
            outs = await asyncio.gather(
                *(ask(stage_agents[n], handoff) for n in stage), return_exceptions=True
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
                seen |= citations.from_messages(messages, keys)
            log.info("stage", thread_id=thread(), agents=list(stage))
        return reports, seen

    async def fixed_evidence(request: str) -> dict:
        evidence = {}
        for name in settings.fixed.tools:
            try:
                tool = by_name[name]
                evidence[name] = await tool.ainvoke({settings.fixed.query_argument: request})
            except Exception as error:  # noqa: BLE001 - C0 records the error as evidence
                log.warning(
                    "fixed_tool_failed", thread_id=thread(), tool=name, error=type(error).__name__
                )
                evidence[name] = {"error": type(error).__name__}
        return evidence

    def after_work(state: State) -> Literal["plan", "critique", "policy"]:
        if state["result"].get("plan_contradicted") and state["replans"] < budget.replans:
            return "plan"
        return "critique" if features.critic else "policy"

    async def critique(state: State, runtime: Runtime):
        await recall(state, runtime.store)
        content = (
            state["request"] + section("Plan", state["plan"]) + section("Answer", state["result"])
        )
        found = await structured(critic, content)
        rounds = state.get("rounds", 0) + (1 if found["objections"] else 0)
        log.info("critique", thread_id=thread(), objections=len(found["objections"]), round=rounds)
        return {"critique": found, "rounds": rounds}

    def after_critique(state: State) -> Literal["work", "policy"]:
        if state["critique"]["objections"] and state["rounds"] <= budget.revision_rounds:
            return "work"
        return "policy"

    async def policy(state: State):
        if not features.policy_gate:
            return {"violations": [], "policy_notes": []}
        verdict = await policies.evaluate(rules, dict(state), tools)
        violations = verdict.violations
        if features.citation_check:
            violations += citations.check(
                state["result"].get("citations", []), state.get("evidence", {})
            )
        if violations:
            log.warning("policy_block", thread_id=thread(), violations=violations)
        return {
            "violations": violations,
            "policy_notes": verdict.notes,
            **({"status": "blocked"} if violations else {}),
        }

    async def guard_output(state: State):
        result = dict(state["result"])
        if features.guardrails:
            findings = await guardrails.classify(models.guard, result["answer"])
            if findings:
                log.warning(
                    "guardrail_block", thread_id=thread(), stage="output", findings=findings
                )
                return {"status": "blocked", "guardrail_findings": findings}
            result["answer"] = guardrails.scrub(result["answer"])
        return {"result": result, "status": "running" if result.get("action") else "done"}

    def stop_or(next_node: str):
        def route(state: State):
            return next_node if state.get("status") == "running" else END

        return route

    def after_policy(state: State) -> Literal["guard_output", "episode"]:
        return "guard_output" if state.get("status") == "running" else "episode"

    def after_guard_output(state: State) -> Literal["review", "episode", "__end__"]:
        if state.get("status") == "running":
            return "review"
        return "episode" if state.get("status") == "done" else END

    def start(state: State) -> Literal["guard_input", "reflect"]:
        return "reflect" if state.get("close") else "guard_input"

    async def episode(state: State, runtime: Runtime):
        """The end of a run. LangMem's store manager corrects the session facts that the run
        contradicts, and the run is kept as an `Episode` in the session for the close. With
        reflexion off (for example in eval), no close uses the episode, so none is kept. A
        failure here does not fail the run."""
        store = runtime.store
        if store is None:
            return {}
        review_ = state.get("review") or {}
        outcome = {
            "plan": state.get("plan"),
            "status": state.get("status"),
            "answer": (state.get("result", {}).get("answer") or "")[:1000],
            "action": state.get("result", {}).get("action"),
            "action_result": state.get("action_result"),
            "critic_objections": state.get("critique", {}).get("objections", []),
            "policy_violations": state.get("violations", []),
            "policy_notes": state.get("policy_notes", []),
            "replans": state.get("replans", 0),
            "review": {k: review_.get(k) for k in ("decision", "reason") if review_.get(k)},
        }
        summary = AIMessage(json.dumps(outcome, default=str))
        if (
            features.session_memory
            and features.session_upkeep
            and await memory.items(store, session(), limit=1)
        ):
            run = [*state.get("messages", [])[state.get("run_start", 0) :], summary]
            try:
                await memory.upkeep(store, models.default, thread(), run, prompts["upkeep"])
            except Exception as error:  # noqa: BLE001 - the run is done; the facts stay as they are
                log.warning("upkeep_failed", thread_id=thread(), error=type(error).__name__)
        if features.episodic_memory and features.reflexion:
            run = [HumanMessage(state["request"]), summary]
            try:
                keys = await memory.record_episode(
                    store, models.default, thread(), run, prompts["episode"]
                )
                log.info("episode", thread_id=thread(), episodes=len(keys))
            except Exception as error:  # noqa: BLE001 - the run is done; only its episode is lost
                log.warning("episode_failed", thread_id=thread(), error=type(error).__name__)
        return {}

    async def reflect(state: State, runtime: Runtime):
        """Reflexion at session close. It makes approval requests for general memory, and
        proposes prompt changes. A failure here keeps the session open for a retry."""
        if not features.reflexion or runtime.store is None:
            return {"close": False}
        try:
            return {"close": False, **await propose_from_session(state, runtime.store)}
        except Exception as error:  # noqa: BLE001 - the session stays open, so close it again
            log.warning("reflect_failed", thread_id=thread(), error=type(error).__name__)
            return {"close": False}

    async def propose_from_session(state: State, store) -> dict:
        """Only model steps: nothing is written to general memory here. A failure returns no
        update, so a retry does the same work again. Requests that still wait for review stay."""
        tenant = state.get("session_tenant")
        new_scope, limit = memory.scope_of(tenant), settings.memory.similar
        requests = list(state.get("memory_requests", []))
        update: dict = {}

        saved = await memory.snapshot(store, episodes()) if features.episodic_memory else {}
        closed = set(state.get("episodes_closed", []))
        new_episodes = []
        for key, content in saved.items():
            if key in closed:
                continue
            try:
                new_episodes.append(memory.parse("episodic", content))
            except ValueError:
                log.warning("reflect_invalid_episode", thread_id=thread(), key=key)
        update["episodes_closed"] = sorted(closed | set(saved))

        if features.session_memory:
            baseline = state.get("baseline", {})
            now_ = await memory.snapshot(store, session())
            changed = memory.changes(baseline, now_)
            if any(changed.values()):
                candidates = [
                    tuple(b["general"])
                    for k, b in baseline.items()
                    if b.get("general") and now_.get(k) != b["content"]
                ]
                for fact in changed["new_facts"]:
                    candidates += await memory.similar(
                        store, "semantic", tenant, fact, limit, indexed
                    )
                candidates += [tuple(b["general"]) for b in baseline.values() if b.get("general")]
                requests += await memory.curate(
                    store,
                    models.default,
                    "semantic",
                    thread(),
                    candidates,
                    {**changed, "episodes": new_episodes},
                    prompts["facts"],
                    new_scope,
                )
            update["baseline"] = memory.rebase(baseline, now_)

        if new_episodes:
            candidates = []
            for found in new_episodes:
                candidates += await memory.similar(store, "episodic", tenant, found, limit, indexed)
            requests += await memory.curate(
                store,
                models.default,
                "episodic",
                thread(),
                candidates,
                {"new_episodes": new_episodes},
                prompts["episodes"],
                new_scope,
            )

        messages, start = state.get("messages", []), state.get("messages_closed", 0)
        if features.procedural_memory and len(messages) > start:
            feedback = (
                json.dumps({"episodes": new_episodes}, default=str)
                if new_episodes
                else "No feedback was recorded."
            )
            update["proposed_prompts"] = await memory.optimize_prompts(
                models.default,
                settings.memory.optimizer,
                defaults,
                [(messages[start:], feedback)],
                prompts["improve"],
            )
        update["messages_closed"] = len(messages)
        log.info("reflect", thread_id=thread(), requests=len(requests))
        return {**update, "memory_requests": requests}

    def after_reflect(state: State) -> Literal["memory_review", "__end__"]:
        return "memory_review" if state.get("memory_requests") else END

    async def memory_review(
        state: State, runtime: Runtime
    ) -> Command[Literal["memory_review", "__end__"]]:
        """Approval for general memory, with LangChain's human-in-the-loop request and reply.
        Each request is approved, edited (its content only), or rejected. An invalid reply
        writes nothing and asks again."""
        requests = state["memory_requests"]
        response = interrupt(memory.review_request(requests))
        try:
            decisions = memory.decided(requests, response)
        except ValueError as error:
            log.warning("memory_review_invalid", thread_id=thread(), error=str(error))
            return Command(goto="memory_review")
        source = f"session:{thread()}"
        written, created = [], set()
        for asked, args in decisions:
            kind = asked["name"].removeprefix("manage_general_")
            key = await memory.write(runtime.store, kind, args, source) if args else None
            written.append({"request": asked, "approved": args is not None, "key": key})
            if args and args["action"] == "create":
                created.add((kind, args["scope"]))
        for kind, scope in created:
            if kind == "episodic":
                await memory.cap(runtime.store, kind, scope, settings.memory.max_episodes, source)
        log.info("memory_review", thread_id=thread(), written=sum(w["approved"] for w in written))
        return Command(goto=END, update={"memory_requests": [], "memory_written": written})

    async def review(
        state: State,
    ) -> Command[Literal["review", "act", "policy", "episode"]]:
        action = state["result"]["action"]
        expected = payload_hash(action)
        request = {"action": action, "payload_sha256": expected}
        if notes := state.get("policy_notes"):
            request["policy_notes"] = notes
        decision = interrupt(request)
        kind = decision.get("decision") if isinstance(decision, dict) else None
        log.info(
            "review",
            thread_id=thread(),
            decision=kind,
            reviewer=decision.get("reviewer") if isinstance(decision, dict) else None,
            hash_matches=isinstance(decision, dict) and decision.get("payload_sha256") == expected,
        )
        if kind == "approve" and decision.get("payload_sha256") == expected:
            return Command(goto="act", update={"payload_sha256": expected, "review": decision})
        if kind == "edit":
            try:
                edited = Action.model_validate(decision.get("payload")).model_dump()
            except ValueError:
                return Command(goto="review", update={"review": {"decision": "invalid_edit"}})
            result = {**state["result"], "action": edited}
            return Command(goto="policy", update={"result": result, "review": decision})
        if kind == "reject":
            reply = {"error": "rejected_by_reviewer", "reason": decision.get("reason")}
            return Command(
                goto="episode",
                update={
                    "status": "rejected",
                    "review": decision,
                    "messages": action_messages(action, expected, reply, failed=True),
                },
            )
        return Command(goto="review", update={"review": {"decision": "stale_or_invalid"}})

    async def act(state: State, runtime: Runtime):
        update = await write(state, runtime)
        action = state["result"]["action"]
        if update["status"] == "blocked":
            log.warning("action_blocked", thread_id=thread(), violations=update["violations"])
            reply, failed = {"error": update["violations"]}, True
        else:
            log.info("action_done", thread_id=thread(), tool=action["tool"])
            reply, failed = update["action_result"], False
        messages = action_messages(action, payload_hash(action), reply, failed)
        return {**update, "messages": messages}

    async def write(state: State, runtime: Runtime):
        action = state["result"]["action"]
        sha = payload_hash(action)
        if not features.policy_gate:
            return {"status": "blocked", "violations": ["policy_gate_off_so_no_live_write"]}
        if sha != state.get("payload_sha256"):
            return {"status": "blocked", "violations": ["approval_does_not_match_payload"]}
        tool = by_name.get(action["tool"])
        if action["tool"] not in settings.action_tools or tool is None:
            return {"status": "blocked", "violations": ["action_tool_not_permitted"]}
        store, actions = runtime.store, action_namespace(tenant_of(state))
        if store is not None and (done := await store.aget(actions, sha)) is not None:
            return {"status": "done", "action_result": done.value["result"]}
        arguments = dict(action["arguments"])
        if settings.approval_argument:
            arguments[settings.approval_argument] = sha
        output = json.loads(json.dumps(await tool.ainvoke(arguments), default=str))
        if store is not None:
            record = {
                "action": action,
                "review": state.get("review"),
                "result": output,
                "at": datetime.now(UTC).isoformat(timespec="seconds"),
            }
            await store.aput(actions, sha, record)
        return {"status": "done", "action_result": output}

    retry = RetryPolicy(max_attempts=3)
    graph = StateGraph(State, input_schema=InputState)
    graph.add_node("guard_input", guard_input)
    graph.add_node("remember", remember)
    graph.add_node("plan", plan, retry_policy=retry)
    graph.add_node("work", work, retry_policy=retry)
    graph.add_node("critique", critique, retry_policy=retry)
    graph.add_node("policy", policy)
    graph.add_node("guard_output", guard_output, retry_policy=retry)
    graph.add_node("review", review)
    graph.add_node("act", act)
    graph.add_node("episode", episode)
    graph.add_node("reflect", reflect)
    graph.add_node("memory_review", memory_review)
    if settings.memory.summarize:
        graph.add_node(
            "summarize",
            SummarizationNode(
                model=models.default,
                max_tokens=settings.memory.history_tokens,
                max_tokens_before_summary=settings.memory.summarize_after_tokens or None,
                max_summary_tokens=settings.memory.summary_tokens,
            ),
        )
    graph.add_conditional_edges(START, start)
    graph.add_conditional_edges("guard_input", stop_or("remember"), ["remember", END])
    if settings.memory.summarize:
        graph.add_edge("remember", "summarize")
        graph.add_edge("summarize", "plan")
    else:
        graph.add_edge("remember", "plan")
    graph.add_edge("plan", "work")
    graph.add_conditional_edges("work", after_work)
    graph.add_conditional_edges("critique", after_critique)
    graph.add_conditional_edges("policy", after_policy)
    graph.add_conditional_edges("guard_output", after_guard_output)
    graph.add_edge("act", "episode")
    graph.add_edge("episode", END)
    graph.add_conditional_edges("reflect", after_reflect)
    return graph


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
