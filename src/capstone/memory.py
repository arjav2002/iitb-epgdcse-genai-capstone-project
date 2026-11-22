"""Long-term memory in the LangGraph store, in the three LangMem kinds.

- `semantic`: facts, as `Triple`s. The agents keep them with the LangMem tools in the session
  memory, `session_namespace(user, thread)`. A new session starts with a copy of the general
  facts.
- `episodic`: one `Episode` for each run, in `episode_namespace(user, thread)`. The general
  episodes are few-shot examples for every agent.
- `procedural`: an `AgentPrompt` for each agent. The newest approved prompt of an agent replaces
  its prompt in code, for every agent.

General memory is in `general_namespace(kind)`. An item is `pending` until a person approves or
rejects it, and the person can edit a pending item before that. Only approved items are in use.
When a session closes, the reflect step proposes general memory from it: LangMem's store
manager edits draft copies of the general facts, each new episode is a proposal, and LangMem's
prompt optimizer proposes changes to the agents' prompts. A proposal can replace (`replaces`)
or retire (`retires`) a general item. Its approval takes the old item out of use.

An item can belong to one tenant (one organization whose data must stay apart). An item with no
tenant is shared. A tenant sees the shared items and its own, never those of another tenant.
Freeze copies the approved items into a named playbook, which the held-out run uses unchanged."""

import json
import re
from datetime import UTC, datetime
from types import EllipsisType
from typing import Literal
from uuid import uuid4

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AnyMessage, HumanMessage
from langgraph.store.base import BaseStore
from pydantic import BaseModel

from capstone.schemas import AgentPrompt, Episode, Triple

Kind = Literal["semantic", "episodic", "procedural"]
KINDS: dict[str, type[BaseModel]] = {
    "semantic": Triple,
    "episodic": Episode,
    "procedural": AgentPrompt,
}
STATUSES = ("pending", "approved", "rejected", "superseded", "retired", "applied")

SESSION = "memories"
EPISODES = "episodes"
ANONYMOUS = "anonymous"
"""The user of a session that names no user."""
SESSION_TEMPLATE = (SESSION, "{user_id}", "{thread_id}")
"""The LangMem namespace template. LangMem fills it from `config["configurable"]`."""
DRAFT_LIMIT = 10
"""The store manager sees at most 10 drafts: without a vector index, a store search returns its
first 10 items."""


class NotPending(ValueError):
    """Only a pending proposal can be edited or reviewed."""


def general_namespace(kind: str) -> tuple[str, ...]:
    return ("general", kind)


def playbook_namespace(name: str, kind: str | None = None) -> tuple[str, ...]:
    return ("playbook", name, kind) if kind else ("playbook", name)


def session_namespace(user: str, thread: str) -> tuple[str, ...]:
    return (SESSION, user, thread)


def episode_namespace(user: str, thread: str) -> tuple[str, ...]:
    return (EPISODES, user, thread)


def draft_namespace(thread: str) -> tuple[str, ...]:
    return ("drafts", thread)


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def visible(value: dict, tenant: str | None | EllipsisType) -> bool:
    """`...` means every tenant (for a reviewer). `None` means only the shared items."""
    return tenant is ... or value.get("tenant") in (None, tenant)


def parse(kind: str, content) -> dict:
    if kind not in KINDS:
        raise KeyError(kind)
    return KINDS[kind].model_validate(content).model_dump()


async def propose(
    store: BaseStore,
    kind: str,
    content,
    source: str,
    tenant: str | None = None,
    replaces: str | None = None,
    retires: str | None = None,
) -> str:
    """A pending item. `replaces` or `retires` names the general item that it changes."""
    key = uuid4().hex
    value = {
        "kind": kind,
        "content": parse(kind, content),
        "status": "pending",
        "source": source,
        "tenant": tenant,
        "created_at": now(),
        **({"replaces": replaces} if replaces else {}),
        **({"retires": retires} if retires else {}),
    }
    await store.aput(general_namespace(kind), key, value)
    return key


async def pending(store: BaseStore, kind: str, key: str) -> dict:
    item = await store.aget(general_namespace(kind), key) if kind in KINDS else None
    if item is None:
        raise KeyError(key)
    if item.value.get("status") != "pending":
        raise NotPending(f"{key} is {item.value.get('status')}, not pending")
    return item.value


async def edit(store: BaseStore, kind: str, key: str, content, editor: str) -> dict:
    """A reviewer's change to a pending proposal. It stays pending; the first proposed content
    stays in `proposed_content`."""
    value = await pending(store, kind, key)
    if value.get("retires"):
        raise NotPending("a retirement has no content to edit")
    value = {
        **value,
        "content": parse(kind, content),
        "proposed_content": value.get("proposed_content", value["content"]),
        "edited_by": editor,
        "edited_at": now(),
    }
    await store.aput(general_namespace(kind), key, value)
    return value


async def review(
    store: BaseStore, kind: str, key: str, approve: bool, reviewer: str, reason: str
) -> dict:
    namespace = general_namespace(kind)
    value = await pending(store, kind, key)
    retirement = bool(value.get("retires"))
    value = {
        **value,
        # An approved retirement is not an item in use: it only takes the old item out of use.
        "status": ("applied" if retirement else "approved") if approve else "rejected",
        "reviewer": reviewer,
        "reason": reason,
        "reviewed_at": now(),
    }
    await store.aput(namespace, key, value)
    old_key = value.get("replaces") or value.get("retires")
    old = await store.aget(namespace, old_key) if approve and old_key else None
    # Only a proposal with the same tenant scope can take an item out of use.
    if old is not None and old.value.get("tenant") == value.get("tenant"):
        status = "retired" if retirement else "superseded"
        await store.aput(namespace, old_key, {**old.value, "status": status, "by": key})
    return value


async def delete(store: BaseStore, kind: str, key: str) -> None:
    await store.adelete(general_namespace(kind), key)


async def items(store: BaseStore, namespace) -> dict:
    """The items in exactly `namespace` (search also matches longer namespaces)."""
    found = await store.asearch(namespace, limit=1000)
    return {i.key: i.value for i in found if tuple(i.namespace) == tuple(namespace)}


async def listed(
    store: BaseStore,
    kind: str,
    status: str | None = None,
    tenant: str | None | EllipsisType = ...,
    playbook: str = "",
) -> dict:
    namespace = playbook_namespace(playbook, kind) if playbook else general_namespace(kind)
    return {
        key: value
        for key, value in (await items(store, namespace)).items()
        if (status is None or value.get("status") == status) and visible(value, tenant)
    }


async def in_use(store: BaseStore, kind: str, playbook: str, tenant: str | None) -> dict:
    """The approved items, or the frozen playbook's items, that `tenant` can see."""
    if playbook:
        return await listed(store, kind, tenant=tenant, playbook=playbook)
    return await listed(store, kind, status="approved", tenant=tenant)


async def freeze(store: BaseStore, name: str, tenant: str | None = None) -> dict[str, int]:
    """Copy the approved items that `tenant` can see (only shared items when no tenant)."""
    if await store.asearch(playbook_namespace(name), limit=1):
        raise ValueError(f"playbook {name} is already frozen")
    counts = {}
    for kind in KINDS:
        approved = await listed(store, kind, status="approved", tenant=tenant)
        for key, value in approved.items():
            await store.aput(playbook_namespace(name, kind), key, value)
        counts[kind] = len(approved)
    return counts


def newest(found: dict) -> list[tuple[str, dict]]:
    return sorted(found.items(), key=lambda kv: kv[1].get("created_at", ""), reverse=True)


# Semantic memory


async def general_facts(
    store: BaseStore, playbook: str, limit: int, tenant: str | None = None
) -> dict[str, dict]:
    """The newest `limit` general facts that a new session starts with."""
    found = await in_use(store, "semantic", playbook, tenant)
    return dict(newest(found)[: max(limit, 0)])


async def seed(store: BaseStore, namespace, facts: dict[str, dict]) -> dict[str, dict]:
    """Copy general facts into a session namespace, as the LangMem tools store them. The keys are
    UUIDs, because the LangMem tools accept only a UUID as a memory ID. Returns the baseline
    for `changes`."""
    baseline = {}
    for general_id, value in facts.items():
        key = str(uuid4())
        await store.aput(namespace, key, {"content": value["content"]})
        baseline[key] = {"content": value["content"], "general_id": general_id}
    return baseline


async def snapshot(store: BaseStore, namespace) -> dict:
    """Key -> content of each memory in `namespace`."""
    return {
        key: value["content"]
        for key, value in (await items(store, namespace)).items()
        if value.get("content") is not None
    }


def changes(baseline: dict[str, dict], now_: dict) -> dict[str, list]:
    """What the agents did to the session memory since the baseline."""
    new, changed, deleted = [], [], []
    for key, content in now_.items():
        before = baseline.get(key)
        if before is None:
            new.append(content)
        elif content != before["content"]:
            if before.get("general_id"):
                changed.append({"before": before["content"], "after": content})
            else:
                new.append(content)
    for key, before in baseline.items():
        if key not in now_ and before.get("general_id"):
            deleted.append(before["content"])
    return {"new_facts": new, "changed_general_facts": changed, "deleted_general_facts": deleted}


def touched(baseline: dict[str, dict], now_: dict) -> list[str]:
    """The general IDs of the copies that the agents changed or deleted."""
    return [
        before["general_id"]
        for key, before in baseline.items()
        if before.get("general_id") and now_.get(key) != before["content"]
    ]


def rebase(baseline: dict[str, dict], now_: dict) -> dict[str, dict]:
    """The baseline after a close: the memory as it is now. A copy keeps its general ID."""
    return {
        key: {"content": content, "general_id": (baseline.get(key) or {}).get("general_id")}
        for key, content in now_.items()
    }


async def clear(store: BaseStore, namespace) -> None:
    for key in await items(store, namespace):
        await store.adelete(namespace, key)


async def write_drafts(store: BaseStore, namespace, general_ids: list[str]) -> dict[str, dict]:
    """Copy general facts into the draft namespace, in the store manager's format, with the
    general fact's key. Returns general ID -> {"content", "tenant"} as it was."""
    await clear(store, namespace)
    drafts = {}
    for key in dict.fromkeys(general_ids):
        if len(drafts) == DRAFT_LIMIT:
            break
        item = await store.aget(general_namespace("semantic"), key)
        if item is None or item.value.get("status") != "approved":
            continue
        content = parse("semantic", item.value["content"])
        await store.aput(namespace, key, {"kind": "Triple", "content": content})
        drafts[key] = {"content": content, "tenant": item.value.get("tenant")}
    return drafts


async def draft_proposals(store: BaseStore, namespace, drafts: dict[str, dict]) -> list[dict]:
    """What the store manager did to the drafts, as arguments for `propose`. A draft that does
    not fit the `Triple` schema is left out."""
    proposals = []
    found = await snapshot(store, namespace)
    for key, content in found.items():
        try:
            content = parse("semantic", content)
        except ValueError:
            continue
        if key not in drafts:
            proposals.append({"content": content})
        elif content != drafts[key]["content"]:
            proposals.append({"content": content, "replaces": key, "tenant": drafts[key]["tenant"]})
    for key, old in drafts.items():
        if key not in found:
            proposals.append({"content": old["content"], "retires": key, "tenant": old["tenant"]})
    return proposals


async def draft_facts(
    store: BaseStore,
    model: BaseChatModel,
    thread: str,
    general_ids: list[str],
    session: dict,
    instructions: str,
    tenant: str | None,
) -> list[dict]:
    """LangMem's store manager edits draft copies of the general facts with what `session`
    shows. Returns each edit as arguments for `propose_all`; the general facts do not change.
    A change to a shared fact is a shared proposal, marked with the session's tenant."""
    from langmem import create_memory_store_manager

    namespace = draft_namespace(thread)
    drafts = await write_drafts(store, namespace, general_ids)
    manager = create_memory_store_manager(
        model,
        schemas=[Triple],
        instructions=instructions,
        enable_inserts=True,
        enable_deletes=True,
        namespace=namespace,
        store=store,
        query_limit=DRAFT_LIMIT,
    )
    try:
        await manager.ainvoke({"messages": [HumanMessage(json.dumps(session, default=str))]})
        found = await draft_proposals(store, namespace, drafts)
    finally:
        await clear(store, namespace)
    return [{**p, "tenant": p.get("tenant", tenant), "origin_tenant": tenant} for p in found]


async def propose_all(store: BaseStore, kind: str, proposals: list[dict], source: str) -> list[str]:
    """Each proposal is {"content", "tenant", and optionally "replaces", "retires", and
    "origin_tenant" (the tenant whose session made a shared proposal)}."""
    keys = []
    for p in proposals:
        extra = {k: p[k] for k in ("replaces", "retires") if p.get(k)}
        key = await propose(store, kind, p["content"], source, p.get("tenant"), **extra)
        if (origin := p.get("origin_tenant")) and origin != p.get("tenant"):
            item = await store.aget(general_namespace(kind), key)
            await store.aput(general_namespace(kind), key, {**item.value, "origin_tenant": origin})
        keys.append(key)
    return keys


# Episodic memory


async def record_episode(
    store: BaseStore, model: BaseChatModel, namespace, run: list[AnyMessage], instructions: str
) -> list[str]:
    """LangMem's memory manager writes the run as one `Episode` in the session's episodes."""
    from langmem import create_memory_manager

    manager = create_memory_manager(
        model,
        schemas=[Episode],
        instructions=instructions,
        enable_inserts=True,
        enable_updates=False,
        enable_deletes=False,
    )
    keys = []
    for extracted in await manager.ainvoke({"messages": run}):
        key = str(uuid4())
        content = parse("episodic", extracted.content)
        await store.aput(namespace, key, {"kind": "Episode", "content": content})
        keys.append(key)
    return keys


def words(text: str) -> set[str]:
    return {w for w in re.findall(r"\w+", text.lower()) if len(w) > 2}


async def examples(
    store: BaseStore, playbook: str, tenant: str | None, request: str, limit: int
) -> list[dict]:
    """The general episodes that share the most words with the request, as few-shot examples."""
    asked = words(request)
    scored = []
    for _, value in newest(await in_use(store, "episodic", playbook, tenant)):
        episode = value["content"]
        if score := len(asked & words(episode["observation"])):
            scored.append((score, episode))
    scored.sort(key=lambda x: x[0], reverse=True)  # stable: the newest first on a tie
    return [episode for _, episode in scored[: max(limit, 0)]]


# Procedural memory


async def prompts(store: BaseStore, playbook: str, tenant: str | None) -> dict[str, tuple]:
    """Agent -> (key, item) of the prompt in use: the newest approved one, and a tenant's own
    prompt before a shared one."""
    found = await in_use(store, "procedural", playbook, tenant)
    best = {}
    order = sorted(
        found.items(), key=lambda kv: (kv[1].get("tenant") is not None, kv[1]["created_at"])
    )
    for key, value in order:
        best[value["content"]["agent"]] = (key, value)
    return best


async def optimize_prompts(
    store: BaseStore,
    model: BaseChatModel,
    optimizer: str,
    defaults: dict[str, str],
    trajectories: list[tuple],
    instructions: str,
    tenant: str | None,
    playbook: str = "",
) -> list[dict]:
    """LangMem's multi-prompt optimizer reads the trajectories and their feedback, and changes
    the prompts of the agents that need it. Returns each change as arguments for `propose_all`.

    A tenant's trajectories change only that tenant's prompt: when the prompt in use is shared,
    the proposal is the tenant's own prompt, which `prompts` puts before the shared one."""
    from langmem import create_multi_prompt_optimizer

    active = await prompts(store, playbook, tenant)
    current = {
        name: active[name][1]["content"]["prompt"] if name in active else text
        for name, text in defaults.items()
    }
    given = [
        {"name": n, "prompt": p, "update_instructions": instructions} for n, p in current.items()
    ]
    updated = await create_multi_prompt_optimizer(model, kind=optimizer).ainvoke(
        {"trajectories": trajectories, "prompts": given}
    )
    proposals = []
    for prompt in updated:
        name, text = prompt["name"], (prompt.get("prompt") or "").strip()
        if name not in current or not text or text == current[name].strip():
            continue  # the optimizer returns an empty prompt when it changes nothing
        key, old = active.get(name, (None, {}))
        same_scope = key is not None and old.get("tenant") == tenant
        proposals.append(
            {
                "content": {"agent": name, "prompt": text},
                "tenant": tenant,
                "replaces": key if same_scope else None,
            }
        )
    return proposals


async def improve_prompts(store: BaseStore, *args, source: str, **kwargs) -> list[str]:
    """`optimize_prompts`, then propose each change."""
    found = await optimize_prompts(store, *args, **kwargs)
    return await propose_all(store, "procedural", found, source)
