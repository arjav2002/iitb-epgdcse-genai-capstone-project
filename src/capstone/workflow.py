import json
import time
from typing import TypedDict

import httpx
from langgraph.errors import GraphRecursionError
from langgraph.graph import END, StateGraph
from langgraph.types import Command, interrupt
from pydantic import ValidationError

from capstone.config import Settings
from capstone.policy import PolicyEngine
from capstone.schemas import (
    AgentResult,
    CaseRecord,
    DecisionPayload,
    DecisionRequest,
    Passage,
    ReviewRequest,
)
from capstone.security import DomainError, canonical_hash, looks_injected, scrub_data


class GraphState(TypedDict, total=False):
    case_id: str
    tenant_id: str
    request: dict
    plan: dict
    evidence: list[dict]
    memory: list[dict]
    outputs: dict[str, dict]
    payload: dict | None
    status: str
    round_count: int
    tool_calls: int
    model_calls: int
    route: str
    needs_evidence: bool
    approval_token: str
    feedback: str
    record_id: str | None


CORE_ROLES = {"proposer", "critic", "decider", "action", "supervisor"}


class Workflow:
    def __init__(
        self,
        settings: Settings,
        repository,
        tools,
        provider,
        checkpointer,
        store,
        signer,
        node_handlers: dict | None = None,
    ):
        self.settings, self.repository, self.tools, self.provider = (
            settings,
            repository,
            tools,
            provider,
        )
        self.store, self.signer = store, signer
        self.policy = PolicyEngine(settings.rules)
        self.handlers = {
            "plan": self._plan,
            "retrieve": self._retrieve,
            "specialists": self._specialists,
            "decider": self._decider,
            "policy": self._policy,
            "guardrails": self._guardrails,
            "human": self._human,
            "action": self._action,
            **(node_handlers or {}),
        }
        graph = StateGraph(GraphState)
        for node in settings.graph.nodes:
            if node.kind not in self.handlers and node.kind != "agent":
                raise ValueError(f"Register a handler for node kind: {node.kind}")
            graph.add_node(node.name, self._node(node))
        graph.set_entry_point(settings.graph.start)
        for node in settings.graph.nodes:
            if node.next:
                graph.add_edge(node.name, END if node.next == "__end__" else node.next)
            else:
                graph.add_conditional_edges(
                    node.name,
                    lambda state: state.get("route", "continue"),
                    {
                        key: END if value == "__end__" else value
                        for key, value in node.routes.items()
                    },
                )
        self.graph = graph.compile(checkpointer=checkpointer, store=store)

    def _node(self, node):
        async def execute(incoming: GraphState):
            state = dict(incoming)
            await self._event(state, node.name, "node_started", f"Started {node.name}.")
            start = time.monotonic()
            if node.kind == "agent":
                await self._agent(state, node.role)
            else:
                await self.handlers[node.kind](state)
            await self._publish(state)
            await self._event(
                state,
                node.name,
                "node_completed",
                f"Completed {node.name}.",
                {"elapsed_seconds": time.monotonic() - start},
            )
            return state

        return execute

    def _config(self, tenant: str, case_id: str):
        return {
            "configurable": {"thread_id": f"{tenant}:{case_id}"},
            "recursion_limit": 100,
        }

    async def _event(self, state, node, kind, message, data=None):
        await self.repository.event(state["tenant_id"], state["case_id"], node, kind, message, data)

    async def _publish(self, state):
        payload = DecisionPayload.model_validate(state["payload"]) if state.get("payload") else None
        await self.repository.save_case(
            CaseRecord(
                id=state["case_id"],
                tenant_id=state["tenant_id"],
                request=DecisionRequest.model_validate(state["request"]),
                status=state.get("status", "running"),
                payload=payload,
                payload_hash=canonical_hash(payload) if payload else None,
                record_id=state.get("record_id"),
                feedback=state.get("feedback"),
            )
        )

    async def _tool(self, state, role, name, arguments, allowlist, write=False):
        if state["tool_calls"] >= self.settings.tool_budget:
            raise DomainError("BUDGET_EXHAUSTED", "The tool budget is exhausted.")
        state["tool_calls"] += 1
        await self._event(state, role, "tool_call", f"Called {name}.", {"arguments": arguments})
        data = await self.tools.call(
            name,
            arguments,
            role=role,
            tenant=state["tenant_id"],
            allowlist=allowlist,
            write=write,
        )
        await self._event(state, role, "tool_result", f"Completed {name}.", {"result": data})
        return data

    async def _plan(self, state):
        specialists = state["request"].get("specialists")
        if specialists is None:
            specialists = [role for role in self.settings.agents if role not in CORE_ROLES]
        if any(role not in self.settings.agents or role in CORE_ROLES for role in specialists):
            raise DomainError("UNKNOWN_ROLE", "Choose configured specialist roles.")
        state["plan"] = {
            "question": state["request"]["question"],
            "options": [option["id"] for option in state["request"]["options"]],
            "specialists": specialists,
            "evidence_requirements": ["source", "date", "version", "passage ID"],
            "tool_budget": self.settings.tool_budget,
            "maximum_revision_rounds": self.settings.max_rounds,
            "stop_conditions": ["human review", "missing evidence", "budget exhaustion"],
        }
        await self._event(state, "plan", "plan", "Created the plan.", state["plan"])

    async def _retrieve(self, state):
        state["evidence"] = []
        state["needs_evidence"] = False
        if self.settings.features.tools:
            try:
                data = await self._tool(
                    state,
                    "supervisor",
                    "knowledge.search",
                    {"query": state["request"]["question"], "limit": self.settings.retrieval.limit},
                    ["knowledge.search"],
                )
                state["evidence"] = data
            except DomainError as error:
                state["needs_evidence"] = True
                await self._event(
                    state,
                    "retrieve",
                    "replan",
                    "Evidence retrieval failed; review is required.",
                    {"error": error.code, "retryable": error.retryable},
                )
        if self.settings.features.memory:
            state["memory"] = await self.memory(
                state["tenant_id"], tags=state["request"].get("tags", {})
            )
        else:
            state["memory"] = []

    def _context(self, state, role, observations):
        context = {
            "request": state["request"],
            "plan": state["plan"],
            "evidence": state["evidence"],
            "memory": state["memory"],
            # Reviews are anonymous to the critic and decider.
            "reviews": list(state["outputs"].values()),
            "observations": observations,
            "allowed_tools": {
                name: self.tools.services.specs[name].schema.model_json_schema()
                for name in self.settings.agents[role].tools
                if name in self.tools.services.specs
                and self.tools.services.specs[name].mode == "read"
            }
            if self.settings.features.tools
            else {},
        }
        while len(json.dumps(context)) > self.settings.context_chars:
            if context["memory"]:
                context["memory"] = context["memory"][:-1]
            elif context["reviews"]:
                context["reviews"] = context["reviews"][1:]
            elif context["evidence"]:
                context["evidence"] = context["evidence"][:-1]
            elif context["observations"]:
                context["observations"] = context["observations"][1:]
            else:
                raise DomainError("CONTEXT_EXHAUSTED", "The request exceeds the context budget.")
        return context

    async def _agent(self, state, role):
        if role == "critic" and not self.settings.features.critic:
            state["outputs"][role] = AgentResult(no_substantiated_flaw=True).model_dump(mode="json")
            return
        observations = []
        for _ in range(self.settings.agent_turns):
            state["model_calls"] += 1
            result = await self.provider.turn(
                role, self.settings, self._context(state, role, observations)
            )
            await self._event(
                state,
                role,
                "model_call",
                "Completed a model call.",
                {
                    "model": "mock"
                    if self.settings.provider == "mock"
                    else self.settings.agents[role].model,
                    "temperature": self.settings.agents[role].temperature,
                    "usage": getattr(self.provider, "usage", {}),
                },
            )
            if result.final is not None:
                if (
                    role == "critic"
                    and not result.final.objections
                    and not result.final.no_substantiated_flaw
                ):
                    raise DomainError("CRITIC_CONTRACT", "The critic must object or state no flaw.")
                state["outputs"] = {**state["outputs"], role: result.final.model_dump(mode="json")}
                await self._event(
                    state,
                    role,
                    "agent_result",
                    f"Recorded the {role} review.",
                    result.final.model_dump(mode="json"),
                )
                return
            call = result.tool_call
            try:
                data = await self._tool(
                    state, role, call.name, call.arguments, self.settings.agents[role].tools
                )
                observations.append({"tool": call.name, "untrusted_data": data})
            except DomainError as error:
                observations.append({"tool": call.name, "error": error.code})
                state["needs_evidence"] = True
                await self._event(
                    state, role, "tool_error", "A tool call failed.", {"error": error.code}
                )
        raise DomainError("AGENT_BUDGET", "The agent did not finish within its turn budget.")

    async def _specialists(self, state):
        for role in state["plan"]["specialists"]:
            await self._agent(state, role)

    async def _decider(self, state):
        await self._agent(state, "decider")
        result = AgentResult.model_validate(state["outputs"]["decider"])
        if result.request_revision and state["round_count"] < self.settings.max_rounds:
            state["round_count"] += 1
            state["route"] = "revise"
            await self._event(
                state,
                "decider",
                "replan",
                "Requested a bounded revision.",
                {"round": state["round_count"]},
            )
            return
        state["route"] = "continue"
        if result.request_revision:
            state["needs_evidence"] = True
        state["payload"] = DecisionPayload(
            case_id=state["case_id"],
            tenant_id=state["tenant_id"],
            question=state["request"]["question"],
            options=DecisionRequest.model_validate(state["request"]).options,
            ranking=result.ranking,
            rationale=result.claims,
            objections=[
                objection
                for review in state["outputs"].values()
                for objection in AgentResult.model_validate(review).objections
            ],
            residual_risks=["Mock output is not a business recommendation."]
            if self.settings.provider == "mock"
            else [],
            round_count=state["round_count"],
        ).model_dump(mode="json")

    async def _policy(self, state):
        payload = DecisionPayload.model_validate(state["payload"])
        if self.settings.features.policy:
            payload = self.policy.validate(
                payload, [Passage.model_validate(passage) for passage in state["evidence"]]
            )
        else:
            payload.status = "NEEDS_EVIDENCE"
        state["payload"] = payload.model_dump(mode="json")

    async def _guardrails(self, state):
        payload = DecisionPayload.model_validate(state["payload"])
        if self.settings.features.policy:
            payload = self.policy.validate(
                payload, [Passage.model_validate(passage) for passage in state["evidence"]]
            )
        if (
            state.get("needs_evidence")
            or any(looks_injected(passage["text"]) for passage in state["evidence"])
            or scrub_data(payload.model_dump(mode="json")) != payload.model_dump(mode="json")
        ):
            if payload.status != "BLOCKED":
                payload.status = "NEEDS_EVIDENCE"
            payload.residual_risks.append("Evidence, tool, or output guardrails require review.")
        state["payload"] = payload.model_dump(mode="json")

    async def _human(self, state):
        if self.settings.features.simulation:
            state["status"] = "simulation_complete"
            return
        state["status"] = "awaiting_review"
        await self._publish(state)
        response = interrupt(
            {
                "payload": state["payload"],
                "payload_hash": canonical_hash(DecisionPayload.model_validate(state["payload"])),
            }
        )
        state["feedback"] = response["reason"]
        state["status"] = "approved" if response["action"] == "approve" else "rejected"
        state["approval_token"] = response.get("approval_token", "")

    async def _action(self, state):
        if self.settings.features.simulation or state["status"] != "approved":
            return
        result = await self._tool(
            state,
            "action",
            "decisions.record",
            {"payload": state["payload"], "approval_token": state["approval_token"]},
            ["decisions.record"],
            write=True,
        )
        state["record_id"] = result["record_id"]
        state["status"] = "recorded"
        if self.settings.features.memory:
            await self.store.aput(
                (state["tenant_id"], "decisions"),
                state["case_id"],
                {
                    "record_id": state["record_id"],
                    "payload": state["payload"],
                    "feedback": state["feedback"],
                    "conditions": state["request"].get("tags", {}),
                    "approved": True,
                    "saved_at": time.time(),
                },
            )

    async def run(self, tenant: str, case_id: str) -> CaseRecord:
        async with self.repository.lock_case(tenant, case_id):
            record = await self.repository.get_case(tenant, case_id)
            if record.status in {"recorded", "rejected", "awaiting_review", "simulation_complete"}:
                return record
            config = self._config(tenant, case_id)
            checkpoint = await self.graph.aget_state(config)
            initial = (
                None
                if checkpoint.values
                else {
                    "case_id": case_id,
                    "tenant_id": tenant,
                    "request": record.request.model_dump(mode="json"),
                    "status": "running",
                    "round_count": 0,
                    "tool_calls": 0,
                    "model_calls": 0,
                    "outputs": {},
                    "evidence": [],
                    "memory": [],
                    "needs_evidence": False,
                    "route": "continue",
                }
            )
            await self._drive(initial, config, tenant, case_id)
            return await self.repository.get_case(tenant, case_id)

    async def _drive(self, command, config, tenant, case_id):
        try:
            await self.graph.ainvoke(command, config)
        except (DomainError, ValidationError, httpx.HTTPError, GraphRecursionError) as error:
            record = await self.repository.get_case(tenant, case_id)
            record.status = "failed"
            await self.repository.save_case(record)
            await self.repository.event(
                tenant,
                case_id,
                "supervisor",
                "workflow_error",
                "The workflow stopped without recording a decision.",
                {"error": error.code if isinstance(error, DomainError) else type(error).__name__},
            )
            raise

    async def review(self, tenant: str, case_id: str, request: ReviewRequest, reviewer: str):
        async with self.repository.lock_case(tenant, case_id):
            record = await self.repository.get_case(tenant, case_id)
            if record.status != "awaiting_review" or request.payload_hash != record.payload_hash:
                raise DomainError("APPROVAL_MISMATCH", "Review the current pending payload.")
            config = self._config(tenant, case_id)
            if request.action == "edit":
                payload = request.edited_payload
                if (
                    payload.case_id != record.id
                    or payload.tenant_id != tenant
                    or payload.question != record.request.question
                    or {option.id for option in payload.options}
                    != {option.id for option in record.request.options}
                ):
                    raise DomainError("INVALID_EDIT", "An edit cannot change the case identity.")
                decider = next(
                    node.name for node in self.settings.graph.nodes if node.kind == "decider"
                )
                await self.graph.aupdate_state(
                    config,
                    {
                        "payload": payload.model_dump(mode="json"),
                        "approval_token": "",
                        "feedback": request.reason,
                        "route": "continue",
                        "status": "running",
                    },
                    as_node=decider,
                )
                await self._drive(None, config, tenant, case_id)
            else:
                if request.action == "approve" and record.payload.status != "READY":
                    raise DomainError(
                        "POLICY_BLOCK", "A blocked or unsupported decision cannot pass."
                    )
                token = (
                    self.signer.issue(record.payload, reviewer)
                    if request.action == "approve"
                    else ""
                )
                await self._drive(
                    Command(
                        resume={
                            "action": request.action,
                            "reason": request.reason,
                            "approval_token": token,
                        }
                    ),
                    config,
                    tenant,
                    case_id,
                )
            await self.repository.event(
                tenant,
                case_id,
                "human",
                request.action,
                "Recorded human feedback.",
                {"reason": request.reason},
            )
            return await self.repository.get_case(tenant, case_id)

    async def memory(self, tenant: str, tags: dict | None = None):
        if not self.settings.features.memory:
            raise DomainError("MEMORY_DISABLED", "Long-term memory is disabled.")
        result = []
        for group in ["decisions", "lessons"]:
            items = await self.store.asearch((tenant, group), limit=100)
            for item in items:
                value = item.value
                if time.time() - value.get("saved_at", 0) > self.settings.memory_days * 86400:
                    await self.store.adelete(item.namespace, item.key)
                    continue
                conditions = value.get("conditions", {})
                if value.get("approved") and (
                    tags is None
                    or (conditions and all(tags.get(k) == v for k, v in conditions.items()))
                ):
                    result.append({"id": item.key, "group": group, **value})
        return result
