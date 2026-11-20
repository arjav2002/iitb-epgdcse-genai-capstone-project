import json
import time
from typing import TypedDict

import httpx
from langgraph.errors import GraphRecursionError
from langgraph.graph import END, StateGraph
from langgraph.types import Command, interrupt
from pydantic import ValidationError

from capstone.core.config import Settings
from capstone.core.security import DomainError, canonical_hash, looks_injected, scrub_data
from capstone.modules.cve_intelligence.services.assurance import decision_rules
from capstone.modules.deliberation.models.decision import (
    AgentResult,
    CaseRecord,
    DecisionPayload,
    DecisionRequest,
    ReviewRequest,
)
from capstone.modules.deliberation.services.contracts import OUTPUT_VALIDATORS
from capstone.modules.deliberation.services.policy import PolicyEngine
from capstone.modules.knowledge.models.passage import Passage
from capstone.modules.memory.services.memory import MemoryService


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
    active_node: str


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
        output_validators: dict | None = None,
    ):
        self.settings, self.repository, self.tools, self.provider = (
            settings,
            repository,
            tools,
            provider,
        )
        self.store, self.signer = store, signer
        self.policy = PolicyEngine(settings.rules)
        self.output_validators = {**OUTPUT_VALIDATORS, **(output_validators or {})}
        for contract in settings.contracts.values():
            for validator in contract.validators:
                if validator not in self.output_validators:
                    raise ValueError(f"Register an output validator: {validator}")
        self.handlers = {
            "plan": self._plan,
            "retrieve": self._retrieve,
            "policy": self._policy,
            "guardrails": self._guardrails,
            "human": self._human,
            "action": self._action,
            **(node_handlers or {}),
        }
        graph = StateGraph(GraphState)
        for node in settings.graph.nodes:
            if node.kind not in self.handlers and node.kind not in {"agent", "agents", "rank"}:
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
            state["active_node"] = node.name
            await self._event(state, node.name, "node_started", f"Started {node.name}.")
            start = time.monotonic()
            if node.kind == "agent":
                await self._agent(state, node.agent)
            elif node.kind == "agents":
                await self._agents(state)
            elif node.kind == "rank":
                await self._rank(state, node.agent)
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
        request = DecisionRequest.model_validate(state["request"])
        if request.cve is not None:
            current = await self.repository.get_case(state["tenant_id"], state["case_id"])
            if current.request.cve is not None:
                request.cve.approved_notion_pages = current.request.cve.approved_notion_pages
        await self.repository.save_case(
            CaseRecord(
                id=state["case_id"],
                tenant_id=state["tenant_id"],
                request=request,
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
        selected = state["request"].get("agents")
        available = [name for name, agent in self.settings.agents.items() if agent.selectable]
        if selected is not None and any(name not in available for name in selected):
            raise DomainError("UNKNOWN_AGENT", "Choose configured selectable agents.")
        groups = {
            node.name: [
                name
                for name in (node.agents if node.agents is not None else available)
                if selected is None or name in selected
            ]
            for node in self.settings.graph.nodes
            if node.kind == "agents"
        }
        state["plan"] = {
            "question": state["request"]["question"],
            "options": [option["id"] for option in state["request"]["options"]],
            "agents": list(dict.fromkeys(name for names in groups.values() for name in names)),
            "groups": groups,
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
                if self.settings.cve_tools:
                    context = state["request"].get("cve")
                    if context is None:
                        raise DomainError(
                            "MISSING_CASE_CONTEXT", "Structured CVE context is required."
                        )
                    advisory = await self._tool(
                        state,
                        "retrieve",
                        "cve.lookup",
                        {"cve_id": context["cve_id"]},
                        ["cve.lookup"],
                    )
                    case_input = await self._tool(
                        state,
                        "retrieve",
                        "evidence.read_case",
                        {"case_id": state["case_id"]},
                        ["evidence.read_case"],
                    )
                    state["plan"]["case_input"] = case_input
                    passages = await self._tool(
                        state,
                        "retrieve",
                        "evidence.search",
                        {
                            "case_id": state["case_id"],
                            "query": state["request"]["question"],
                            "limit": self.settings.retrieval.limit,
                        },
                        ["evidence.search"],
                    )
                    state["evidence"] = passages + advisory["passages"]
                    state["needs_evidence"] = not passages or not advisory["passages"]
                else:
                    data = await self._tool(
                        state,
                        state["active_node"],
                        "knowledge.search",
                        {
                            "query": state["request"]["question"],
                            "limit": self.settings.retrieval.limit,
                        },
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
            # Subsequent agents receive anonymous contributions.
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

    async def _record_model_call(
        self, state: GraphState, role: str, error_code: str | None = None
    ) -> None:
        agent = self.settings.agents[role]
        await self._event(
            state,
            role,
            "model_call",
            "Rejected a model response." if error_code else "Completed a model call.",
            {
                "model": "mock" if self.settings.provider == "mock" else agent.model,
                "temperature": agent.temperature,
                "usage": getattr(self.provider, "usage", {}),
                "request_id": getattr(self.provider, "last_request_id", None),
                "response_model": getattr(self.provider, "response_model", None),
                "output_format": self.settings.output_format,
                "output_contract": agent.contract,
                "max_output_tokens": agent.max_output_tokens,
                "reasoning_enabled": self.settings.reasoning_enabled,
                **({"error": error_code} if error_code else {}),
            },
        )

    async def _agent(self, state, role):
        observations = []
        correction_used = False
        for attempt in range(self.settings.agent_turns):
            state["model_calls"] += 1
            try:
                result = await self.provider.turn(
                    role, self.settings, self._context(state, role, observations)
                )
            except DomainError as error:
                if error.code not in {"INVALID_MODEL_RESPONSE", "INVALID_CITATION"}:
                    raise
                await self._record_model_call(state, role, error.code)
                if (
                    not self.settings.cve_tools
                    or correction_used
                    or attempt + 1 == self.settings.agent_turns
                ):
                    raise
                correction_used = True
                observations.append(
                    {"validation_errors": [{"validator": error.code, "required": str(error)}]}
                )
                continue
            await self._record_model_call(state, role)
            if result.final is not None:
                contract_id = self.settings.agents[role].contract
                issues = []
                if contract_id is not None and self.settings.features.contracts:
                    for name in self.settings.contracts[contract_id].validators:
                        issue = self.output_validators[name](result.final, state["request"])
                        if issue is not None:
                            issues.append({"validator": name, "required": issue})
                if issues:
                    observations.append({"validation_errors": issues})
                    await self._event(
                        state,
                        role,
                        "agent_validation_error",
                        "The output contract requires correction.",
                        {"issues": issues},
                    )
                    continue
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

    async def _agents(self, state):
        for role in state["plan"]["groups"][state["active_node"]]:
            await self._agent(state, role)

    async def _rank(self, state, agent_id):
        await self._agent(state, agent_id)
        result = AgentResult.model_validate(state["outputs"][agent_id])
        if result.request_revision and state["round_count"] < self.settings.max_rounds:
            state["round_count"] += 1
            state["route"] = "revise"
            await self._event(
                state,
                state["active_node"],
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
            results = None
            if self.settings.cve_tools:
                checks = await self._tool(
                    state,
                    "policy",
                    "assurance.check_rollouts",
                    {
                        "case_id": state["case_id"],
                        "options": [option.model_dump(mode="json") for option in payload.options],
                    },
                    ["assurance.check_rollouts"],
                )
                results = decision_rules(checks)
            payload = self.policy.validate(
                payload,
                [Passage.model_validate(passage) for passage in state["evidence"]],
                results,
            )
        else:
            payload.status = "NEEDS_EVIDENCE"
        state["payload"] = payload.model_dump(mode="json")

    async def _guardrails(self, state):
        payload = DecisionPayload.model_validate(state["payload"])
        if self.settings.features.policy and not self.settings.cve_tools:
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
            state["active_node"],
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
                "workflow",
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
                decision_node = next(
                    node.name for node in self.settings.graph.nodes if node.kind == "rank"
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
                    as_node=decision_node,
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
        return await MemoryService(self.settings, self.repository, self.store).list(tenant, tags)
