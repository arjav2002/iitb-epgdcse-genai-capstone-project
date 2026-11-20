import asyncio
import json

import httpx
import psycopg
from pydantic import JsonValue, ValidationError

from capstone.core.config import Settings
from capstone.core.security import ApprovalSigner, DomainError
from capstone.modules.cve_intelligence.services.assurance import decision_rules
from capstone.modules.cve_intelligence.services.mcp_tools import (
    DomainTools,
    RolloutCheck,
    advisory_scope,
    case_scope,
)
from capstone.modules.deliberation.services.policy import PolicyEngine, calculate_cost
from capstone.modules.knowledge.services.files import read_allowed_file
from capstone.modules.knowledge.services.retrieval import Retriever
from capstone.modules.tools.models.tools import (
    Calculate,
    Check,
    GetPassage,
    Query,
    ReadFile,
    Record,
    Search,
    ToolFailure,
    ToolResult,
    ToolSpec,
)

TOOL_SPECS = {
    "knowledge.read_file": ToolSpec("knowledge", "read_file", "read", ReadFile),
    "knowledge.search": ToolSpec("knowledge", "search", "read", Search),
    "knowledge.get_passage": ToolSpec("knowledge", "get_passage", "read", GetPassage),
    "records.query": ToolSpec("records", "query", "read", Query),
    "policy.check": ToolSpec("policy", "check", "read", Check),
    "policy.calculate": ToolSpec("policy", "calculate", "read", Calculate),
    "decisions.record": ToolSpec("decisions", "record_decision", "write", Record),
}


class ToolServices:
    def __init__(
        self,
        settings: Settings,
        repository,
        retriever: Retriever,
        signer: ApprovalSigner | None = None,
        *,
        fixtures: bool = False,
    ):
        self.settings, self.repository, self.retriever, self.signer = (
            settings,
            repository,
            retriever,
            signer,
        )
        self.policy = PolicyEngine(settings.rules)
        self.handlers = {}
        self.specs = dict(TOOL_SPECS)
        self.domain = DomainTools(repository, retriever, fixtures=fixtures)
        self.domain.register(self)

    def register(self, name: str, spec: ToolSpec, handler):
        """Register a typed extension before the workflow starts."""
        if name in self.specs:
            raise ValueError(f"Tool already registered: {name}")
        self.specs[name] = spec
        self.handlers[name] = handler

    async def call(self, name: str, arguments: dict, tenant: str) -> ToolResult:
        spec = self.specs.get(name)
        if spec is None:
            return ToolResult(
                error=ToolFailure(code="UNKNOWN_TOOL", message="The tool is unknown.")
            )
        try:
            args = spec.schema.model_validate(arguments)
            if name in self.handlers:
                data = await self.handlers[name](args, tenant)
            elif isinstance(args, ReadFile):
                data = await asyncio.to_thread(
                    read_allowed_file, self.settings.files, args.root_id, args.path
                )
            elif isinstance(args, Search):
                passages = await self.retriever.search(tenant, args.query, args.limit)
                data = [passage.model_dump(mode="json") for passage in passages]
            elif isinstance(args, GetPassage):
                data = (await self.repository.get_passage(tenant, args.passage_id)).model_dump(
                    mode="json"
                )
            elif isinstance(args, Query):
                query = self.settings.queries.get(args.query_name)
                if query is None or {"tenant_id", "row_limit"}.intersection(args.parameters):
                    raise DomainError("QUERY_NOT_ALLOWED", "Choose an approved named read query.")
                rows = await self.repository.read_query(
                    query, {**args.parameters, "tenant_id": tenant}, args.limit
                )
                data = json.loads(json.dumps(rows, default=str))
            elif isinstance(args, Check):
                data = [result.model_dump() for result in self.policy.check(args.options)]
            elif isinstance(args, Calculate):
                data = calculate_cost(**args.model_dump())
            elif isinstance(args, Record):
                if self.settings.features.simulation or self.signer is None:
                    raise DomainError("WRITE_DISABLED", "This environment cannot record decisions.")
                if args.payload.tenant_id != tenant:
                    raise DomainError("ACCESS_DENIED", "The decision belongs to another tenant.")
                claims = self.signer.verify(args.payload, args.approval_token)
                scopes = ("",)
                results = None
                if self.settings.cve_tools:
                    record = await self.repository.get_case(tenant, args.payload.case_id)
                    if record.request.cve is None:
                        raise DomainError(
                            "MISSING_CASE_CONTEXT", "Structured CVE context is required."
                        )
                    scopes = (case_scope(record.id), advisory_scope(record.request.cve.cve_id))
                    results = decision_rules(
                        await self.domain.check(
                            RolloutCheck(case_id=record.id, options=args.payload.options),
                            tenant,
                        )
                    )
                passages = [
                    await self.repository.get_passage(tenant, citation.passage_id, scopes)
                    for claim in args.payload.rationale + args.payload.objections
                    for citation in claim.citations
                ]
                checked = self.policy.validate(args.payload, passages, results)
                if checked != args.payload or checked.status != "READY":
                    raise DomainError(
                        "POLICY_BLOCK", "The exact decision does not pass validation."
                    )
                data = {"record_id": await self.repository.commit(args.payload, claims["nonce"])}
            else:
                raise DomainError("UNKNOWN_TOOL", "No handler is registered for this tool.")
            return ToolResult(data=data)
        except ValidationError:
            return ToolResult(
                error=ToolFailure(code="INVALID_INPUT", message="The tool input is invalid.")
            )
        except DomainError as error:
            return ToolResult(
                error=ToolFailure(code=error.code, message=str(error), retryable=error.retryable)
            )
        except (psycopg.Error, httpx.HTTPError) as error:
            return ToolResult(
                error=ToolFailure(
                    code="TOOL_UNAVAILABLE",
                    message=f"The {spec.server} dependency failed ({type(error).__name__}).",
                    retryable=True,
                )
            )


class ToolRouter:
    def __init__(self, settings: Settings, services: ToolServices, transport=None):
        self.settings, self.services, self.transport = settings, services, transport

    async def call(
        self,
        name: str,
        arguments: dict,
        *,
        role: str,
        tenant: str,
        allowlist: list[str],
        write: bool = False,
    ) -> JsonValue:
        spec = self.services.specs.get(name)
        if not self.settings.features.tools or spec is None or name not in allowlist:
            raise DomainError("TOOL_DENIED", "The role cannot use this tool.")
        if spec.mode == "write" and not write:
            raise DomainError("WRITE_DENIED", "Only the approved action node can write.")
        try:
            spec.schema.model_validate(arguments)
        except ValidationError as error:
            raise DomainError("INVALID_INPUT", "The tool input is invalid.") from error
        use_transport = self.transport is not None and not (
            self.settings.cve_tools and spec.server in {"decisions", "knowledge"}
        )
        result = (
            await self.transport.call(spec, arguments)
            if use_transport
            else await self.services.call(name, arguments, tenant)
        )
        if result.error:
            raise DomainError(result.error.code, result.error.message, result.error.retryable)
        return result.data
