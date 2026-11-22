"""The LangGraph graph. The shape of the graph is here, in code.

Agents and prompts are code too (`capstone.team`). The JSON settings choose the team, the
models, the MCP servers, the budgets, and the feature switches.

A run (one request): START -> guard_input -> remember -> plan -> work -> critique -> policy ->
guard_output -> review -> act -> finish -> END

A close (input `{"close": true}`): START -> reflect -> END

- `remember` starts the session memory once per thread: it copies the approved general lessons
  into the session's LangMem namespace. Every agent has the LangMem tools for that namespace.
- `finish` keeps a short outcome of each run that no guardrail blocked.
- `reflect` is Reflexion when the session closes. From the outcomes and from what the agents
  did to the session memory, it proposes pending general lessons: new ones, corrections, and
  retirements. A person must approve each one.
- `work` is C0 (fixed workflow), C1 (one agent with all tools), or C2 (a supervisor that
  calls specialists as tools, with a typed hand-off).
- `work` goes back to `plan` when a tool result contradicts the plan (bounded).
- `work` answers again when a citation names a passage that no tool returned, or a quote that
  is not in the passage (bounded). The policy step checks the citations again.
- `critique` sends the result back to `work` while it has objections (bounded).
- `review` pauses with `interrupt()`. An approval is valid only for the exact payload hash.
  An edit makes a new payload, which goes through the policy gate and review again.

Short-term memory is the documented LangGraph way: `messages` in the state, with
`add_messages`, kept by the checkpointer for each thread. Each request, the work step's tool
calls and replies, and each reviewed action (as a tool call and its `ToolMessage`) go in it.
The planner and the work step see it, trimmed with `trim_messages`. So a later run on the same
thread sees what an earlier approved write returned."""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from langchain.agents import create_agent
from langchain.agents.structured_output import ToolStrategy
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, ToolMessage, trim_messages
from langchain_core.messages.utils import count_tokens_approximately
from langchain_core.tools import BaseTool, StructuredTool
from langgraph.config import get_config
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import Command, RetryPolicy, interrupt

from capstone import citations, guardrails, memory, policies
from capstone import team as teams
from capstone.logs import get_logger
from capstone.schemas import (
    Action,
    Critique,
    Handoff,
    InputState,
    Lesson,
    Plan,
    Report,
    Result,
    SessionReflection,
    State,
)
from capstone.settings import Evidence, Settings
from capstone.tools import agent_tools, middleware, session_memory_tools

ACTIONS = ("actions",)
log = get_logger("capstone.graph")


def thread() -> str | None:
    return get_config().get("configurable", {}).get("thread_id")


def session() -> tuple[str, ...]:
    """The session memory namespace, from the same config keys that the LangMem tools use."""
    configurable = get_config().get("configurable", {})
    return memory.session_namespace(
        configurable.get("user_id") or memory.ANONYMOUS, configurable["thread_id"]
    )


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

    def history(state: State) -> list[AnyMessage]:
        if settings.memory.history_tokens <= 0:
            return []
        return trim_messages(
            state.get("messages", []),
            max_tokens=settings.memory.history_tokens,
            strategy="last",
            token_counter=count_tokens_approximately,
            start_on="human",
        )

    remembering = session_memory_tools() if features.session_memory else []

    def agent(name: str, prompt: str, agent_tools_: list[BaseTool], output, remember=True):
        agent_tools_ = [*agent_tools_, *(remembering if remember else [])]
        return create_agent(
            models.default,
            agent_tools_,
            system_prompt=prompt,
            response_format=ToolStrategy(output),
            middleware=middleware(settings, name, agent_tools_),
            name=name,
        )

    roster = crew.roster()
    actions = action_catalogue([by_name[n] for n in settings.action_tools if n in by_name])
    planner = agent("planner", f"{prompts['plan']}\n\nAgents:\n{roster}{actions}", [], Plan)
    critic = agent("critic", prompts["critic"], [], Critique)
    reflector = agent(
        "reflector", prompts["reflect_session"], [], SessionReflection, remember=False
    )

    if settings.graph == "fixed":
        worker = agent("fixed", prompts["fixed"] + actions, [], Result)
    elif settings.graph == "single":
        worker = agent(
            "single", prompts["single"] + actions, agent_tools(tools, crew.tools()), Result
        )
    else:
        specialists = [
            specialist(
                n,
                a.description,
                agent(n, a.prompt, agent_tools(tools, list(a.tools)), Report),
                keys,
            )
            for n, a in crew.agents.items()
        ]
        worker = agent(
            "supervisor",
            f"{prompts['supervisor']}\n\nAgents:\n{roster}{actions}",
            specialists,
            Result,
        )

    async def guard_input(state: State):
        # A new request on a thread starts a new run; only `messages` and `evidence` carry over.
        if "session_tenant" in state and tenant_of(state) != state["session_tenant"]:
            log.warning("tenant_changed_in_session", thread_id=thread())
            return {"status": "blocked", "violations": ["tenant_changed_in_session"]}
        fresh = {
            "plan": {},
            "replans": 0,
            "result": {},
            "critique": {},
            "rounds": 0,
            "violations": [],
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
        """Start the session memory once per thread, with a copy of the general lessons. The
        first request fixes the session's tenant."""
        pinned = {} if "session_tenant" in state else {"session_tenant": tenant_of(state)}
        if not features.session_memory or runtime.store is None or "baseline" in state:
            return pinned
        lessons = await memory.general_lessons(
            runtime.store,
            settings.memory.playbook,
            settings.memory.seed_lessons,
            tenant_of(state),
        )
        baseline = await memory.seed(runtime.store, session(), lessons)
        log.info("session_memory_seeded", thread_id=thread(), lessons=len(baseline))
        return {**pinned, "baseline": baseline}

    async def plan(state: State, runtime: Runtime):
        lessons = []
        if features.lessons and runtime.store is not None:
            lessons = await memory.relevant(
                runtime.store,
                state["request"],
                settings.memory.playbook,
                settings.memory.max_lessons,
                tenant_of(state),
            )
        content = (
            state["request"]
            + section("Lessons from earlier cases", "\n".join(f"- {x}" for x in lessons))
            + section("Earlier plan", state.get("plan"))
            + section("A tool result contradicted it", state.get("result", {}).get("contradiction"))
        )
        replans = state.get("replans", 0) + (1 if state.get("plan") else 0)
        new_plan = await structured(planner, content, history(state))
        log.info(
            "plan",
            thread_id=thread(),
            replan=replans,
            steps=len(new_plan["steps"]),
            lessons=len(lessons),
        )
        return {
            "plan": new_plan,
            "lessons": lessons,
            "replans": replans,
            "rounds": 0,
            "critique": {},
            "result": {},
        }

    async def work(state: State):
        content = (
            state["request"]
            + section("Plan", state["plan"])
            + section("Lessons from earlier cases", "\n".join(f"- {x}" for x in state["lessons"]))
        )
        if state.get("critique", {}).get("objections"):
            content += section("Your earlier answer", state["result"])
            content += section("Objections to answer", state["critique"]["objections"])
        if settings.graph == "fixed":
            fixed = await fixed_evidence(state["request"])
            content += section("Evidence", fixed)
            evidence = citations.passages(fixed, keys)
        else:
            evidence = {}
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

    async def critique(state: State):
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
            return {"violations": []}
        violations = policies.evaluate(rules, dict(state))
        if features.citation_check:
            violations += citations.check(
                state["result"].get("citations", []), state.get("evidence", {})
            )
        if violations:
            log.warning("policy_block", thread_id=thread(), violations=violations)
        return {"violations": violations, **({"status": "blocked"} if violations else {})}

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

    def after_policy(state: State) -> Literal["guard_output", "finish"]:
        return "guard_output" if state.get("status") == "running" else "finish"

    def after_guard_output(state: State) -> Literal["review", "finish", "__end__"]:
        if state.get("status") == "running":
            return "review"
        return "finish" if state.get("status") == "done" else END

    def start(state: State) -> Literal["guard_input", "reflect"]:
        return "reflect" if state.get("close") else "guard_input"

    async def finish(state: State):
        """Keep a short outcome of this run for the reflect step at session close."""
        review_ = state.get("review") or {}
        outcome = {
            "request": state["request"],
            "status": state.get("status"),
            "answer": (state.get("result", {}).get("answer") or "")[:1000],
            "action": state.get("result", {}).get("action"),
            "critic_objections": state.get("critique", {}).get("objections", []),
            "policy_violations": state.get("violations", []),
            "replans": state.get("replans", 0),
            "review": {k: review_.get(k) for k in ("decision", "reason") if review_.get(k)},
        }
        return {"outcomes": [*state.get("outcomes", []), outcome]}

    async def reflect(state: State, runtime: Runtime):
        """Reflexion at session close. It proposes pending general lessons from the session's
        outcomes and its memory changes. A failure here keeps the session open for a retry."""
        if not features.reflexion or runtime.store is None:
            return {"close": False}
        try:
            return {"close": False, **await propose_from_session(state, runtime.store)}
        except Exception as error:  # noqa: BLE001 - the session stays open, so close it again
            log.warning("reflect_failed", thread_id=thread(), error=type(error).__name__)
            return {"close": False}

    async def propose_from_session(state: State, store) -> dict:
        baseline = state.get("baseline", {})
        now_ = await memory.snapshot(store, session()) if features.session_memory else {}
        changed = memory.changes(baseline, now_)
        case = {"outcomes": state.get("outcomes", []), **changed}
        if not any(case.values()):
            log.info("reflect", thread_id=thread(), lessons=0)
            return {"proposed_lessons": []}
        found = SessionReflection.model_validate(
            await structured(reflector, json.dumps(case, default=str))
        )
        source, tenant = f"session:{thread()}", state.get("session_tenant")
        keys = [await memory.propose(store, x, source, tenant) for x in found.lessons]
        touched = {
            c["general_id"]
            for c in changed["changed_general_lessons"] + changed["deleted_general_lessons"]
        }
        for correction in found.corrections:
            old = await store.aget(memory.LESSONS, correction.general_id)
            if correction.general_id not in touched or old is None:
                log.warning("reflect_unknown_general_id", thread_id=thread())
                continue
            if correction.lesson is not None:
                lesson, kind = correction.lesson, {"replaces": correction.general_id}
            else:
                lesson = Lesson.model_validate({k: old.value[k] for k in ("text", "applies_when")})
                kind = {"retires": correction.general_id}
            # A change to a shared lesson is a shared proposal: it changes it for every tenant.
            scope = old.value.get("tenant")
            keys.append(await memory.propose(store, lesson, source, scope, **kind))
        log.info("reflect", thread_id=thread(), lessons=len(keys))
        return {"outcomes": [], "baseline": memory.rebase(baseline, now_), "proposed_lessons": keys}

    async def review(
        state: State,
    ) -> Command[Literal["review", "act", "policy", "finish"]]:
        action = state["result"]["action"]
        expected = payload_hash(action)
        decision = interrupt({"action": action, "payload_sha256": expected})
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
                goto="finish",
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
    graph.add_node("finish", finish)
    graph.add_node("reflect", reflect)
    graph.add_conditional_edges(START, start)
    graph.add_conditional_edges("guard_input", stop_or("remember"), ["remember", END])
    graph.add_edge("remember", "plan")
    graph.add_edge("plan", "work")
    graph.add_conditional_edges("work", after_work)
    graph.add_conditional_edges("critique", after_critique)
    graph.add_conditional_edges("policy", after_policy)
    graph.add_conditional_edges("guard_output", after_guard_output)
    graph.add_edge("act", "finish")
    graph.add_edge("finish", END)
    graph.add_edge("reflect", END)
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
