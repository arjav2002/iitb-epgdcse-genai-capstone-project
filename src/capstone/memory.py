"""Long-term memory in the LangGraph store: Reflexion lessons and frozen playbooks.

A lesson is `pending` until a person approves or rejects it. Only approved lessons apply,
and only when the request contains one of the lesson's `applies_when` words. Freeze copies
the approved lessons into a named playbook, which the held-out run then uses unchanged."""

import re
from datetime import UTC, datetime
from uuid import uuid4

from langgraph.store.base import BaseStore

from capstone.schemas import Lesson

LESSONS = ("lessons",)


def playbook_namespace(name: str) -> tuple[str, ...]:
    return ("playbook", name)


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


async def propose(store: BaseStore, lesson: Lesson, source: str) -> str:
    key = uuid4().hex
    value = {**lesson.model_dump(), "status": "pending", "source": source, "created_at": now()}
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


async def listed(store: BaseStore, namespace=LESSONS, status: str | None = None) -> dict:
    items = await store.asearch(namespace, limit=1000)
    return {i.key: i.value for i in items if status is None or i.value.get("status") == status}


async def freeze(store: BaseStore, name: str) -> int:
    namespace = playbook_namespace(name)
    if await store.asearch(namespace, limit=1):
        raise ValueError(f"playbook {name} is already frozen")
    approved = await listed(store, status="approved")
    for key, value in approved.items():
        await store.aput(namespace, key, value)
    return len(approved)


async def relevant(store: BaseStore, request: str, playbook: str, limit: int) -> list[str]:
    if playbook:
        lessons = await listed(store, playbook_namespace(playbook))
    else:
        lessons = await listed(store, status="approved")
    words = set(re.findall(r"\w+", request.lower()))
    scored = []
    for value in lessons.values():
        score = sum(term.lower() in words for term in value["applies_when"])
        if score:
            scored.append((score, value["text"]))
    return [text for _, text in sorted(scored, reverse=True)[:limit]]
