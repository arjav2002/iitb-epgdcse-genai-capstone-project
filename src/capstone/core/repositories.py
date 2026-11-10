import asyncio
import hashlib
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import UTC, datetime
from uuid import uuid4

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from capstone.core.security import DomainError, canonical_hash, scrub_data
from capstone.modules.deliberation.models.decision import CaseRecord, DecisionPayload, Event
from capstone.modules.knowledge.models.passage import Passage


class MemoryRepository:
    """An explicit test adapter. It is not the persistent development store."""

    def __init__(self):
        self.cases: dict[str, CaseRecord] = {}
        self.logs: dict[str, list[Event]] = {}
        self.passages: dict[tuple[str, str], Passage] = {}
        self.records: dict[str, dict] = {}
        self.locks: dict[str, asyncio.Lock] = {}
        self.commit_lock = asyncio.Lock()

    async def save_case(self, record: CaseRecord):
        self.cases[record.id] = record.model_copy(deep=True)

    async def get_case(self, tenant: str, case_id: str) -> CaseRecord:
        record = self.cases.get(case_id)
        if record is None or record.tenant_id != tenant:
            raise DomainError("NOT_FOUND", "The case is not available.")
        return record.model_copy(deep=True)

    async def list_cases(self, tenant: str) -> list[CaseRecord]:
        return [
            case.model_copy(deep=True) for case in self.cases.values() if case.tenant_id == tenant
        ]

    async def event(self, tenant: str, case_id: str, node: str, kind: str, message: str, data=None):
        await self.get_case(tenant, case_id)
        events = self.logs.setdefault(case_id, [])
        events.append(
            Event(
                id=len(events) + 1,
                node=node,
                kind=kind,
                message=message,
                data=scrub_data(data or {}),
                timestamp=datetime.now(UTC),
            )
        )

    async def events(self, tenant: str, case_id: str, after: int = 0) -> list[Event]:
        await self.get_case(tenant, case_id)
        return [
            event.model_copy(deep=True) for event in self.logs.get(case_id, []) if event.id > after
        ]

    async def put_passages(self, passages: list[Passage]):
        for passage in passages:
            self.passages[(passage.tenant_id, passage.id)] = passage.model_copy(deep=True)

    async def list_passages(self, tenant: str, limit: int = 500) -> list[Passage]:
        return [
            passage.model_copy(deep=True)
            for (owner, _), passage in self.passages.items()
            if owner == tenant
        ][:limit]

    async def get_passage(self, tenant: str, passage_id: str) -> Passage:
        passage = self.passages.get((tenant, passage_id))
        if passage is None:
            raise DomainError("NOT_FOUND", "The passage is not available.")
        return passage.model_copy(deep=True)

    async def read_query(self, query: str, parameters: dict, limit: int):
        raise DomainError("DATABASE_REQUIRED", "Domain record queries require Postgres.")

    @asynccontextmanager
    async def lock_case(self, tenant: str, case_id: str):
        await self.get_case(tenant, case_id)
        lock = self.locks.setdefault(case_id, asyncio.Lock())
        if lock.locked():
            raise DomainError("CASE_BUSY", "The case is already running.")
        async with lock:
            yield

    async def commit(self, payload: DecisionPayload, nonce: str) -> str:
        async with self.commit_lock:
            current = await self.get_case(payload.tenant_id, payload.case_id)
            digest = canonical_hash(payload)
            if current.payload_hash != digest or current.status != "approved":
                raise DomainError("APPROVAL_MISMATCH", "The current case is not approved.")
            existing = self.records.get(payload.case_id)
            if existing:
                if existing["hash"] != digest:
                    raise DomainError("DUPLICATE", "A different decision is already recorded.")
                return existing["id"]
            if any(record["nonce"] == nonce for record in self.records.values()):
                raise DomainError("DUPLICATE", "The approval was already used.")
            record_id = str(uuid4())
            self.records[payload.case_id] = {
                "id": record_id,
                "hash": digest,
                "nonce": nonce,
                "payload": deepcopy(payload.model_dump(mode="json")),
            }
            return record_id


class PostgresRepository:
    def __init__(self, pool: AsyncConnectionPool):
        self.pool = pool

    async def save_case(self, record: CaseRecord):
        async with self.pool.connection() as connection:
            await connection.execute(
                """INSERT INTO cases (id, tenant_id, body) VALUES (%s, %s, %s)
                ON CONFLICT (id) DO UPDATE SET body = EXCLUDED.body
                WHERE cases.tenant_id = EXCLUDED.tenant_id""",
                (record.id, record.tenant_id, Jsonb(record.model_dump(mode="json"))),
            )

    async def get_case(self, tenant: str, case_id: str) -> CaseRecord:
        async with self.pool.connection() as connection:
            cursor = await connection.execute(
                "SELECT body FROM cases WHERE id=%s AND tenant_id=%s", (case_id, tenant)
            )
            row = await cursor.fetchone()
        if row is None:
            raise DomainError("NOT_FOUND", "The case is not available.")
        return CaseRecord.model_validate(row["body"])

    async def list_cases(self, tenant: str) -> list[CaseRecord]:
        async with self.pool.connection() as connection:
            cursor = await connection.execute(
                "SELECT body FROM cases WHERE tenant_id=%s ORDER BY created_at DESC LIMIT 100",
                (tenant,),
            )
            return [CaseRecord.model_validate(row["body"]) for row in await cursor.fetchall()]

    async def event(self, tenant: str, case_id: str, node: str, kind: str, message: str, data=None):
        await self.get_case(tenant, case_id)
        async with self.pool.connection() as connection:
            await connection.execute(
                """INSERT INTO events (tenant_id, case_id, node, kind, message, data)
                VALUES (%s,%s,%s,%s,%s,%s)""",
                (tenant, case_id, node, kind, message, Jsonb(scrub_data(data or {}))),
            )

    async def events(self, tenant: str, case_id: str, after: int = 0) -> list[Event]:
        await self.get_case(tenant, case_id)
        async with self.pool.connection() as connection:
            cursor = await connection.execute(
                """SELECT id,node,kind,message,data,created_at AS timestamp FROM events
                WHERE tenant_id=%s AND case_id=%s AND id>%s ORDER BY id LIMIT 200""",
                (tenant, case_id, after),
            )
            return [Event.model_validate(row) for row in await cursor.fetchall()]

    async def put_passages(self, passages: list[Passage]):
        async with self.pool.connection() as connection:
            for passage in passages:
                await connection.execute(
                    """INSERT INTO passages (tenant_id,id,body,embedding)
                    VALUES (%s,%s,%s,%s::vector)
                    ON CONFLICT (tenant_id,id) DO UPDATE
                    SET body=EXCLUDED.body, embedding=EXCLUDED.embedding""",
                    (
                        passage.tenant_id,
                        passage.id,
                        Jsonb(passage.model_dump(mode="json")),
                        str(passage.embedding),
                    ),
                )

    async def list_passages(self, tenant: str, limit: int = 500) -> list[Passage]:
        async with self.pool.connection() as connection:
            cursor = await connection.execute(
                "SELECT body FROM passages WHERE tenant_id=%s ORDER BY id LIMIT %s",
                (tenant, limit),
            )
            return [Passage.model_validate(row["body"]) for row in await cursor.fetchall()]

    async def get_passage(self, tenant: str, passage_id: str) -> Passage:
        async with self.pool.connection() as connection:
            cursor = await connection.execute(
                "SELECT body FROM passages WHERE tenant_id=%s AND id=%s", (tenant, passage_id)
            )
            row = await cursor.fetchone()
        if row is None:
            raise DomainError("NOT_FOUND", "The passage is not available.")
        return Passage.model_validate(row["body"])

    async def read_query(self, query: str, parameters: dict, limit: int):
        async with self.pool.connection() as connection:
            async with connection.transaction():
                await connection.execute("SET TRANSACTION READ ONLY")
                await connection.execute("SET LOCAL statement_timeout = '3s'")
                cursor = await connection.execute(
                    f"SELECT * FROM ({query}) AS approved_query LIMIT %(row_limit)s",
                    {**parameters, "row_limit": limit},
                )
                return await cursor.fetchall()

    @asynccontextmanager
    async def lock_case(self, tenant: str, case_id: str):
        await self.get_case(tenant, case_id)
        key = int.from_bytes(
            hashlib.sha256(f"{tenant}:{case_id}".encode()).digest()[:8], signed=True
        )
        async with self.pool.connection() as connection:
            cursor = await connection.execute("SELECT pg_try_advisory_lock(%s) AS locked", (key,))
            if not (await cursor.fetchone())["locked"]:
                raise DomainError("CASE_BUSY", "The case is already running.")
            try:
                yield
            finally:
                await connection.execute("SELECT pg_advisory_unlock(%s)", (key,))

    async def commit(self, payload: DecisionPayload, nonce: str) -> str:
        digest = canonical_hash(payload)
        async with self.pool.connection() as connection:
            async with connection.transaction():
                cursor = await connection.execute(
                    "SELECT body FROM cases WHERE tenant_id=%s AND id=%s FOR UPDATE",
                    (payload.tenant_id, payload.case_id),
                )
                row = await cursor.fetchone()
                if row is None:
                    raise DomainError("NOT_FOUND", "The case is not available.")
                case = CaseRecord.model_validate(row["body"])
                if case.payload_hash != digest or case.status != "approved":
                    raise DomainError("APPROVAL_MISMATCH", "The current case is not approved.")
                cursor = await connection.execute(
                    "SELECT id,payload_hash FROM decisions WHERE case_id=%s", (payload.case_id,)
                )
                existing = await cursor.fetchone()
                if existing:
                    if existing["payload_hash"] != digest:
                        raise DomainError("DUPLICATE", "A different decision is already recorded.")
                    return existing["id"]
                cursor = await connection.execute(
                    "SELECT id FROM decisions WHERE approval_nonce=%s", (nonce,)
                )
                if await cursor.fetchone():
                    raise DomainError("DUPLICATE", "The approval was already used.")
                record_id = str(uuid4())
                await connection.execute(
                    """INSERT INTO decisions
                    (id,tenant_id,case_id,payload_hash,approval_nonce,body)
                    VALUES (%s,%s,%s,%s,%s,%s)""",
                    (
                        record_id,
                        payload.tenant_id,
                        payload.case_id,
                        digest,
                        nonce,
                        Jsonb(payload.model_dump(mode="json")),
                    ),
                )
                return record_id


def create_pool(url: str) -> AsyncConnectionPool:
    return AsyncConnectionPool(
        url,
        open=False,
        min_size=1,
        max_size=8,
        kwargs={"autocommit": True, "row_factory": dict_row},
    )
