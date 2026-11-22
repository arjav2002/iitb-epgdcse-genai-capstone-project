"""Long-term memory in the LangGraph store: Reflexion lessons and frozen playbooks.

A lesson is `pending` until a person approves or rejects it. Only approved lessons apply,
and only when the request contains one of the lesson's `applies_when` words. Freeze copies
the approved lessons into a named playbook, which the held-out run then uses unchanged.

A lesson can belong to one tenant (one organization whose data must stay apart). A lesson
with no tenant is shared and applies to all tenants. A tenant sees the shared lessons and
its own lessons, never the lessons of a different tenant.

Session memory is the memory that the agents keep with the LangMem tools during one session,
in `session_namespace(user, thread)`. A new session starts with a copy of the approved general
lessons. When the session closes, `changes` compares the session memory with its baseline, and
the reflect step proposes general lessons from it: new lessons, a corrected lesson
(`replaces`), or the retirement of a wrong lesson (`retires`). The approval of a correction or a
retirement takes the old general lesson out of use."""

import re
from datetime import UTC, datetime
from types import EllipsisType
from uuid import uuid4

from langgraph.store.base import BaseStore

from capstone.schemas import Lesson

LESSONS = ("lessons",)


SESSION = "memories"
ANONYMOUS = "anonymous"
"""The user of a session that names no user."""
SESSION_TEMPLATE = (SESSION, "{user_id}", "{thread_id}")
"""The LangMem namespace template. LangMem fills it from `config["configurable"]`."""


def playbook_namespace(name: str) -> tuple[str, ...]:
    return ("playbook", name)


def session_namespace(user: str, thread: str) -> tuple[str, ...]:
    return (SESSION, user, thread)


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def visible(value: dict, tenant: str | None | EllipsisType) -> bool:
    """`...` means every tenant (for a reviewer). `None` means only the shared lessons."""
    return tenant is ... or value.get("tenant") in (None, tenant)


async def propose(
    store: BaseStore,
    lesson: Lesson,
    source: str,
    tenant: str | None = None,
    replaces: str | None = None,
    retires: str | None = None,
) -> str:
    """A pending lesson. `replaces` or `retires` names the general lesson that it changes."""
    key = uuid4().hex
    value = {
        **lesson.model_dump(),
        "status": "pending",
        "source": source,
        "tenant": tenant,
        "created_at": now(),
        **({"replaces": replaces} if replaces else {}),
        **({"retires": retires} if retires else {}),
    }
    await store.aput(LESSONS, key, value)
    return key


async def review(store: BaseStore, key: str, approve: bool, reviewer: str, reason: str) -> dict:
    item = await store.aget(LESSONS, key)
    if item is None:
        raise KeyError(key)
    retirement = bool(item.value.get("retires"))
    value = {
        **item.value,
        # An approved retirement is not a lesson: it only takes the old lesson out of use.
        "status": ("applied" if retirement else "approved") if approve else "rejected",
        "reviewer": reviewer,
        "reason": reason,
        "reviewed_at": now(),
    }
    await store.aput(LESSONS, key, value)
    old_key = value.get("replaces") or value.get("retires")
    old = await store.aget(LESSONS, old_key) if approve and old_key else None
    # Only a proposal with the same tenant scope can take a lesson out of use.
    if old is not None and old.value.get("tenant") == value.get("tenant"):
        status = "retired" if retirement else "superseded"
        await store.aput(LESSONS, old_key, {**old.value, "status": status, "by": key})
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


async def seed(store: BaseStore, namespace, lessons: dict[str, dict]) -> dict[str, dict]:
    """Copy general lessons into a session namespace. The keys are UUIDs, because the LangMem
    tools accept only a UUID as a memory ID. Returns the baseline for `changes`."""
    baseline = {}
    for general_id, value in lessons.items():
        key = str(uuid4())
        await store.aput(namespace, key, {"content": value["text"]})
        baseline[key] = {"content": value["text"], "general_id": general_id}
    return baseline


async def general_lessons(
    store: BaseStore, playbook: str, limit: int, tenant: str | None = None
) -> dict[str, dict]:
    """The newest `limit` general lessons that a new session starts with."""
    if playbook:
        lessons = await listed(store, playbook_namespace(playbook), tenant=tenant)
    else:
        lessons = await listed(store, status="approved", tenant=tenant)
    newest = sorted(lessons.items(), key=lambda kv: kv[1].get("created_at", ""), reverse=True)
    return dict(newest[: max(limit, 0)])


async def snapshot(store: BaseStore, namespace) -> dict[str, str]:
    items = await store.asearch(namespace, limit=1000)
    return {
        i.key: content
        for i in items
        if tuple(i.namespace) == tuple(namespace)
        and isinstance(content := i.value.get("content"), str)
    }


def changes(baseline: dict[str, dict], now_: dict[str, str]) -> dict[str, list]:
    """What the agents did to the session memory since the baseline."""
    new, changed, deleted = [], [], []
    for key, content in now_.items():
        before = baseline.get(key)
        if before is None:
            new.append(content)
        elif content != before["content"]:
            if before.get("general_id"):
                changed.append(
                    {
                        "general_id": before["general_id"],
                        "before": before["content"],
                        "after": content,
                    }
                )
            else:
                new.append(content)
    for key, before in baseline.items():
        if key not in now_ and before.get("general_id"):
            deleted.append({"general_id": before["general_id"], "text": before["content"]})
    return {
        "new_memories": new,
        "changed_general_lessons": changed,
        "deleted_general_lessons": deleted,
    }


def rebase(baseline: dict[str, dict], now_: dict[str, str]) -> dict[str, dict]:
    """The baseline after a close: the memory as it is now. A copy keeps its general ID."""
    return {
        key: {"content": content, "general_id": (baseline.get(key) or {}).get("general_id")}
        for key, content in now_.items()
    }
