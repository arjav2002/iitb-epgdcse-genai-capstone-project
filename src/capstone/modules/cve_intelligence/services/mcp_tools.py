import os
from datetime import UTC, datetime
from hashlib import sha256

import httpx
from pydantic import Field

from capstone.core.models import StrictModel
from capstone.core.security import DomainError
from capstone.modules.cve_intelligence.intake import CVEId, Rollout
from capstone.modules.cve_intelligence.services.assurance import check_rollout
from capstone.modules.cve_intelligence.services.sources import official_references, red_hat_record
from capstone.modules.deliberation.models.decision import Option
from capstone.modules.knowledge.services.ingestion import index_text, passage_output
from capstone.modules.tools.models.tools import Search, ToolSpec

DOMAIN_SERVERS = ("cve-intelligence", "application-evidence", "remediation-assurance")


class CVELookup(StrictModel):
    cve_id: CVEId


class AdvisorySearch(Search):
    cve_id: CVEId


class CaseLookup(StrictModel):
    case_id: str = Field(min_length=1, max_length=64)


class EvidenceSearch(Search, CaseLookup):
    pass


class EvidenceLookup(CaseLookup):
    passage_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,128}$")


class RolloutCheck(CaseLookup):
    options: list[Option] = Field(min_length=1, max_length=8)


def case_scope(case_id: str) -> str:
    return f"case:{case_id}"


def advisory_scope(cve_id: str) -> str:
    return f"cve:{cve_id}"


class DomainTools:
    def __init__(self, repository, retriever, *, fixtures: bool = False):
        self.repository = repository
        self.retriever = retriever
        self.fixtures = fixtures

    def register(self, services) -> None:
        for name, server, schema, handler in (
            ("cve.lookup", DOMAIN_SERVERS[0], CVELookup, self.lookup),
            ("cve.find_references", DOMAIN_SERVERS[0], CVELookup, self.find_references),
            ("cve.search_advisories", DOMAIN_SERVERS[0], AdvisorySearch, self.search_advisories),
            ("evidence.read_case", DOMAIN_SERVERS[1], CaseLookup, self.read_case),
            ("evidence.search", DOMAIN_SERVERS[1], EvidenceSearch, self.search_evidence),
            ("evidence.get_passage", DOMAIN_SERVERS[1], EvidenceLookup, self.get_passage),
            ("assurance.check_rollouts", DOMAIN_SERVERS[2], RolloutCheck, self.check),
        ):
            services.register(name, ToolSpec(server, name.split(".")[1], "read", schema), handler)

    async def lookup(self, args: CVELookup, tenant: str) -> dict:
        advisory = await self.repository.get_advisory(tenant, args.cve_id)
        if (
            advisory is None
            and not self.fixtures
            and os.getenv("CAPSTONE_LIVE_CVE_SOURCES") == "true"
        ):
            advisory = await self.fetch_red_hat(args.cve_id, tenant)
        if advisory is None:
            raise DomainError("NOT_FOUND", "No CVE record is available for this ID.")
        scope = advisory_scope(args.cve_id)
        passages = [
            await self.repository.get_passage(tenant, passage_id, (scope,))
            for passage_id in advisory["passage_ids"]
        ]
        return {**advisory, "passages": [passage_output(p) for p in passages]}

    async def fetch_red_hat(self, cve_id: str, tenant: str) -> dict | None:
        async with httpx.AsyncClient(timeout=10) as client:
            record = await red_hat_record(client, cve_id)
        if record is None:
            return None
        source = f"https://access.redhat.com/security/cve/{cve_id}"
        retrieved = datetime.now(UTC).isoformat()
        version = sha256(record.model_dump_json().encode()).hexdigest()
        passages = await index_text(
            self.repository,
            self.retriever.embedder,
            tenant,
            advisory_scope(cve_id),
            source=source,
            date=retrieved,
            version=version,
            text="\n".join(record.details)[:12_800],
        )
        advisory = {
            "cve_id": cve_id,
            "source": source,
            "publisher": "Red Hat",
            "coverage": "Red Hat products only",
            "retrieved_at": retrieved,
            "version": version,
            "package_state": record.package_state,
            "affected_release": record.affected_release,
            "passage_ids": [p.id for p in passages],
        }
        await self.repository.save_advisory(tenant, cve_id, advisory)
        return advisory

    async def find_references(self, args: CVELookup, tenant: str) -> list[dict]:
        if self.fixtures:
            return []
        if os.getenv("CAPSTONE_LIVE_CVE_SOURCES") != "true":
            raise DomainError("SEARCH_DISABLED", "Live CVE sources are disabled.")
        async with httpx.AsyncClient(timeout=10) as client:
            leads = await official_references(client, args.cve_id, os.getenv("TAVILY_API_KEY", ""))
        date = datetime.now(UTC).isoformat()
        return [{**lead, "retrieved_at": date, "discovery_source": "Tavily"} for lead in leads]

    async def search_advisories(self, args: AdvisorySearch, tenant: str) -> list[dict]:
        passages = await self.retriever.search_scoped(
            tenant,
            advisory_scope(args.cve_id),
            args.query,
            args.limit,
        )
        return [passage_output(p) for p in passages]

    async def read_case(self, args: CaseLookup, tenant: str) -> dict:
        record = await self.repository.get_case(tenant, args.case_id)
        if record.request.cve is None:
            raise DomainError("MISSING_CASE_CONTEXT", "This case has no structured CVE context.")
        return {
            "case_id": record.id,
            "provenance": "user_supplied",
            **record.request.cve.model_dump(mode="json", exclude={"approved_notion_pages"}),
        }

    async def search_evidence(self, args: EvidenceSearch, tenant: str) -> list[dict]:
        await self.repository.get_case(tenant, args.case_id)
        passages = await self.retriever.search_scoped(
            tenant,
            case_scope(args.case_id),
            args.query,
            args.limit,
        )
        return [passage_output(p) for p in passages]

    async def get_passage(self, args: EvidenceLookup, tenant: str) -> dict:
        record = await self.repository.get_case(tenant, args.case_id)
        scopes = (case_scope(args.case_id),)
        if record.request.cve is not None:
            scopes += (advisory_scope(record.request.cve.cve_id),)
        return passage_output(await self.repository.get_passage(tenant, args.passage_id, scopes))

    async def check(self, args: RolloutCheck, tenant: str) -> list[dict]:
        record = await self.repository.get_case(tenant, args.case_id)
        if record.request.cve is None:
            raise DomainError("MISSING_CASE_CONTEXT", "This case has no structured CVE context.")
        return [
            {"option_id": option.id, **check.model_dump()}
            for option in args.options
            for check in check_rollout(record.request.cve.constraints, option.rollout or Rollout())
        ]
