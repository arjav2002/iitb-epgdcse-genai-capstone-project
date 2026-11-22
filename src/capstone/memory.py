"""Long-term memory in the LangGraph store: Reflexion lessons and frozen playbooks.

A lesson is `pending` until a person approves or rejects it. Only approved lessons apply,
and only when the request contains one of the lesson's `applies_when` words. Freeze copies
the approved lessons into a named playbook, which the held-out run then uses unchanged.

A lesson can belong to one tenant (one organization whose data must stay apart). A lesson
with no tenant is shared and applies to all tenants. A tenant sees the shared lessons and
its own lessons, never the lessons of a different tenant."""

import re
from datetime import UTC, datetime
from types import EllipsisType
from uuid import uuid4

from langgraph.store.base import BaseStore

from capstone.schemas import Lesson

LESSONS = ("lessons",)


def playbook_namespace(name: str) -> tuple[str, ...]:
    return ("playbook", name)


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def visible(value: dict, tenant: str | None | EllipsisType) -> bool:
    """`...` means every tenant (for a reviewer). `None` means only the shared lessons."""
    return tenant is ... or value.get("tenant") in (None, tenant)


async def propose(store: BaseStore, lesson: Lesson, source: str, tenant: str | None = None) -> str:
    key = uuid4().hex
    value = {
        **lesson.model_dump(),
        "status": "pending",
        "source": source,
        "tenant": tenant,
        "created_at": now(),
    }
    await store.aput(LESSONS, key, value)
    return key


async def review(store: BaseStore, key: str, approve: bool, reviewer: str, reason: str) -> dict:
    item = await store.aget(LESSONS, key)
    if item is None:
        raise KeyError(key)
    value = {
        **item.value,
        "status": "approved" if approve else "rejected",
        "reviewer": reviewer,
        "reason": reason,
        "reviewed_at": now(),
    }
    await store.aput(LESSONS, key, value)
    return value


async def delete(store: BaseStore, key: str) -> None:
    await store.adelete(LESSONS, key)


async def listed(
    store: BaseStore,
    namespace=LESSONS,
    status: str | None = None,
    tenant: str | None | EllipsisType = ...,
) -> dict:
    """The lessons in exactly `namespace` (search also matches longer namespaces)."""
    items = await store.asearch(namespace, limit=1000)
    return {
        i.key: i.value
        for i in items
        if tuple(i.namespace) == tuple(namespace)
        and (status is None or i.value.get("status") == status)
        and visible(i.value, tenant)
    }


async def freeze(store: BaseStore, name: str, tenant: str | None = None) -> int:
    """Copy the approved lessons that `tenant` can see (only shared lessons when no tenant)."""
    namespace = playbook_namespace(name)
    if await store.asearch(namespace, limit=1):
        raise ValueError(f"playbook {name} is already frozen")
    approved = await listed(store, status="approved", tenant=tenant)
    for key, value in approved.items():
        await store.aput(namespace, key, value)
    return len(approved)


async def relevant(
    store: BaseStore, request: str, playbook: str, limit: int, tenant: str | None = None
) -> list[str]:
    if playbook:
        lessons = await listed(store, playbook_namespace(playbook), tenant=tenant)
    else:
        lessons = await listed(store, status="approved", tenant=tenant)
    words = set(re.findall(r"\w+", request.lower()))
    scored = []
    for value in lessons.values():
        score = sum(term.lower() in words for term in value["applies_when"])
        if score:
            scored.append((score, value["text"]))
    return [text for _, text in sorted(scored, reverse=True)[:limit]]
