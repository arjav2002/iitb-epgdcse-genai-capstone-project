import time
from uuid import uuid4

from capstone.core.security import DomainError
from capstone.modules.memory.models.lesson import LessonRequest, LessonReview


class MemoryService:
    def __init__(self, settings, repository, store):
        self.settings, self.repository, self.store = settings, repository, store

    def require_enabled(self):
        if not self.settings.features.memory:
            raise DomainError("MEMORY_DISABLED", "Long-term memory is disabled.")

    async def list(self, tenant: str, tags: dict | None = None):
        self.require_enabled()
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

    async def delete(self, tenant: str, key: str):
        self.require_enabled()
        found = False
        for group in ["decisions", "lessons"]:
            if await self.store.aget((tenant, group), key):
                await self.store.adelete((tenant, group), key)
                found = True
        if not found:
            raise DomainError("NOT_FOUND", "The memory entry is not available.")
        return {"deleted": key, "audit_retained": True}

    async def propose_lesson(self, tenant: str, body: LessonRequest):
        self.require_enabled()
        await self.repository.get_case(tenant, body.source_case)
        key = str(uuid4())
        await self.store.aput(
            (tenant, "lessons"),
            key,
            {**body.model_dump(), "approved": False, "saved_at": time.time()},
        )
        return {"id": key, "approved": False}

    async def review_lesson(self, tenant: str, key: str, body: LessonReview):
        self.require_enabled()
        item = await self.store.aget((tenant, "lessons"), key)
        if item is None:
            raise DomainError("NOT_FOUND", "The lesson is not available.")
        await self.store.aput(
            (tenant, "lessons"),
            key,
            {**item.value, "approved": body.approve, "reason": body.reason},
        )
        return {"id": key, "approved": body.approve}
