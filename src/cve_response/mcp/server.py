import asyncio
from collections.abc import Awaitable, Callable
from uuid import UUID

from fastmcp import FastMCP
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from cve_response.core.config import Settings
from cve_response.modules.cases.controllers.case import to_case_read
from cve_response.modules.cases.repositories.case import CaseRepository
from cve_response.modules.cases.schemas.case import CaseRead
from cve_response.modules.cases.services.case import CaseNotFoundError, CaseService

SYNTHETIC_CVE_ID = "CVE-2099-0001"


class CaseInputResult(BaseModel):
    source: str
    found: bool
    case: CaseRead | None = None
    error_code: str | None = None


class FixtureCveRecord(BaseModel):
    cve_id: str
    product: str
    affected_version: str
    description: str


class FixtureCveResult(BaseModel):
    source: str
    found: bool
    record: FixtureCveRecord | None = None


def create_server(case_loader: Callable[[UUID], Awaitable[CaseRead]]) -> FastMCP:
    server = FastMCP("cve-response-evidence")

    @server.tool(annotations={"readOnlyHint": True})
    async def read_case_input(case_id: UUID) -> CaseInputResult:
        """Read the validated input snapshot for one case."""
        try:
            case = await case_loader(case_id)
        except CaseNotFoundError:
            return CaseInputResult(source="case_database", found=False, error_code="CASE_NOT_FOUND")
        return CaseInputResult(source="case_database", found=True, case=case)

    @server.tool(annotations={"readOnlyHint": True})
    async def lookup_cve_fixture(cve_id: str) -> FixtureCveResult:
        """Return a synthetic CVE fixture for local tool wiring tests."""
        if cve_id != SYNTHETIC_CVE_ID:
            return FixtureCveResult(source="synthetic_fixture", found=False)
        return FixtureCveResult(
            source="synthetic_fixture",
            found=True,
            record=FixtureCveRecord(
                cve_id=SYNTHETIC_CVE_ID,
                product="example-logging-core",
                affected_version="1.0.0",
                description="Synthetic vulnerability record for local wiring tests only.",
            ),
        )

    return server


def serve() -> None:
    settings = Settings()
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async def load_case(case_id: UUID) -> CaseRead:
        async with session_factory() as session:
            service = CaseService(session, CaseRepository(session))
            return to_case_read(await service.get(case_id))

    try:
        create_server(load_case).run(transport="stdio")
    finally:
        asyncio.run(engine.dispose())
