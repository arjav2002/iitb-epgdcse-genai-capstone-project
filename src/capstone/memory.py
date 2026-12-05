"""Long-term memory in the LangGraph store: facts (`Triple`) and episodes (`Episode`).

Every item has the same LangMem format, `{"kind": "Triple", "content": ...}`, in three places:

- session: `("session", thread, kind)`. Only one thread uses it. After each run, LangMem's
  store manager keeps the facts there (the agents have no memory tools), and each run is kept
  there as one episode.
- general: `("general", kind)`. Every session uses it. A change goes in only after a person
  approves it.
- archive: `("archive", kind)`. The old version of each changed, removed, or capped
  general item. It is not indexed, and no agent or tool reads it.

Times come from the store (`created_at`, `updated_at`), never from the model. Prompts are not
memory: they are code, and a proposed change is reviewed as a code change.

When a session closes, LangMem's store manager edits draft copies of similar general items,
in `("drafts", thread, kind)`. Each edit becomes a request for the general-memory tool. The
graph asks for approval with the LangChain human-in-the-loop request, and only an approved or
edited request is written, with LangMem's `manage_memory` tool."""

import json
import re
from typing import Literal
from uuid import uuid4

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AnyMessage, HumanMessage
from langgraph.store.base import BaseStore, Item
from pydantic import BaseModel

from capstone.logs import get_logger
from capstone.schemas import Episode, Triple

log = get_logger("capstone.memory")

Kind = Literal["semantic", "episodic"]
KINDS: dict[str, type[BaseModel]] = {"semantic": Triple, "episodic": Episode}
DRAFT_LIMIT = 10
ONE_ATTEMPT = {"configurable": {"max_attempts": 1}}
"""trustcall sends each invalid memory edit back to the model to repair, at most `max_attempts`
times and for every invalid edit at once. One attempt makes no repair calls: an invalid edit is
dropped, so a reply with many invalid edits does not cost many more calls."""
PAGE = 1000


def general_namespace(kind: str) -> tuple[str, ...]:
    return ("general", kind)


def archive_namespace(kind: str) -> tuple[str, ...]:
    return ("archive", kind)


def playbook_namespace(name: str, kind: str) -> tuple[str, ...]:
    return ("playbook", name, kind)


def session_namespace(thread: str, kind: str = "semantic") -> tuple[str, ...]:
    return ("session", thread, kind)


def draft_namespace(thread: str, kind: str) -> tuple[str, ...]:
    return ("drafts", thread, kind)


def parse(kind: str, content) -> dict:
    if kind not in KINDS:
        raise KeyError(kind)
    return KINDS[kind].model_validate(content).model_dump()


def value(kind: str, content: dict) -> dict:
    """The LangMem store manager's format. LangMem's `manage_memory` tool leaves out `kind`, so
    `normalize` adds it."""
    return {"kind": KINDS[kind].__name__, "content": content}


async def normalize(store: BaseStore, namespace, kind: str) -> None:
    for item in await items(store, namespace):
        if "kind" not in item.value and item.value.get("content") is not None:
            await store.aput(namespace, item.key, value(kind, item.value["content"]))


async def items(store: BaseStore, namespace, query: str | None = None, limit: int = PAGE):
    """The items in exactly `namespace`: the best matches for `query` with a vector index, or
    else the newest first."""
    found = await store.asearch(namespace, query=query, limit=limit if query else PAGE)
    found = [i for i in found if tuple(i.namespace) == tuple(namespace)]
    if query is None:
        # Sort by time, the newest first. Reverse before the stable sort, so items with the same
        # time keep the newest first when the store gives the oldest first.
        found.reverse()
        found.sort(key=lambda i: i.updated_at, reverse=True)
    return found[: max(limit, 0)]


async def snapshot(store: BaseStore, namespace) -> dict:
    """Key -> content, the newest first."""
    return {
        i.key: i.value["content"]
        for i in await items(store, namespace)
        if i.value.get("content") is not None
    }


async def clear(store: BaseStore, namespace) -> int:
    count = 0
    while found := await store.asearch(namespace, limit=PAGE):
        for i in found:
            await store.adelete(tuple(i.namespace), i.key)
        count += len(found)
    return count


async def live(
    store: BaseStore,
    kind: str,
    playbook: str = "",
    query: str | None = None,
    limit: int = PAGE,
) -> list[Item]:
    """The general items in use, from a frozen playbook if one is named."""
    namespace = playbook_namespace(playbook, kind) if playbook else general_namespace(kind)
    return await items(store, namespace, query, limit)


async def listed(store: BaseStore, kind: str, archived: bool = False):
    namespace = archive_namespace(kind) if archived else general_namespace(kind)
    return {i.key: i.value for i in await items(store, namespace)}


async def archive(store: BaseStore, kind: str, item: Item, reason: str, source: str):
    """Keep the old version for audit. It is never indexed, so no search can find it."""
    record = {
        **item.value,
        "id": item.key,
        "reason": reason,
        "source": source,
        "created_at": item.created_at.isoformat(),
        "updated_at": item.updated_at.isoformat(),
    }
    await store.aput(archive_namespace(kind), uuid4().hex, record, index=False)


# Semantic memory in the session


async def seed(store: BaseStore, thread: str, facts: list[Item]) -> dict:
    """Copy general facts into the session, as the LangMem tools store them (UUID keys).
    Returns the baseline for `changes`: session key -> content and its general key."""
    baseline = {}
    for item in facts:
        key = str(uuid4())
        content = item.value["content"]
        await store.aput(session_namespace(thread), key, value("semantic", content))
        baseline[key] = {"content": content, "general": item.key}
    return baseline


def changes(baseline: dict[str, dict], now_: dict) -> dict[str, list]:
    """What the session did to its facts since the baseline."""
    new, changed, deleted = [], [], []
    for key, content in now_.items():
        before = baseline.get(key)
        if before is None or (content != before["content"] and not before.get("general")):
            new.append(content)
        elif content != before["content"]:
            changed.append({"before": before["content"], "after": content})
    for key, before in baseline.items():
        if key not in now_ and before.get("general"):
            deleted.append(before["content"])
    return {"new_facts": new, "changed_general_facts": changed, "deleted_general_facts": deleted}


def rebase(baseline: dict[str, dict], now_: dict) -> dict[str, dict]:
    return {
        key: {"content": content, "general": (baseline.get(key) or {}).get("general")}
        for key, content in now_.items()
    }


async def upkeep(
    store: BaseStore, model: BaseChatModel, thread: str, run: list[AnyMessage], instructions: str
) -> None:
    """After a run, LangMem's store manager adds the facts that later turns of the session need,
    and corrects or removes the facts that the run contradicts. This is LangMem's background
    memory: the agents do not call a memory tool. It writes directly: session memory needs no
    approval."""
    from langmem import create_memory_store_manager

    namespace = session_namespace(thread)
    await normalize(store, namespace, "semantic")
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
    await manager.ainvoke({"messages": run}, config=ONE_ATTEMPT)


# Episodic memory in the session


async def record_episode(
    store: BaseStore, model: BaseChatModel, thread: str, run: list[AnyMessage], instructions: str
) -> list[str]:
    """LangMem's memory manager writes the run as one `Episode` in the session."""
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
        await store.aput(session_namespace(thread, "episodic"), key, value("episodic", content))
        keys.append(key)
    return keys


def words(text: str) -> set[str]:
    return {w for w in re.findall(r"\w+", text.lower()) if len(w) > 2}


async def examples(
    store: BaseStore,
    playbook: str,
    request: str,
    limit: int,
    indexed: bool,
) -> list[dict]:
    """General episodes for the request: the nearest ones with a vector index, or else the ones
    that share the most words with it."""
    if limit <= 0:
        return []
    if indexed:
        found = await live(store, "episodic", playbook, query=request, limit=limit)
        return [i.value["content"] for i in found]
    asked, scored = words(request), []
    for item in await live(store, "episodic", playbook):
        episode = item.value["content"]
        if score := len(asked & words(episode["observation"])):
            scored.append((score, episode))
    scored.sort(key=lambda x: x[0], reverse=True)  # stable: the newest first on a tie
    return [episode for _, episode in scored[:limit]]


# General memory: proposals, approval, and writes


async def similar(
    store: BaseStore, kind: str, content: dict, limit: int, indexed: bool
) -> list[str]:
    """The keys of the general items most like `content`: the nearest with a vector index,
    or else the ones that share the most words with it."""
    if limit <= 0:
        return []
    text = json.dumps(content, default=str)
    if indexed:
        return [i.key for i in await live(store, kind, query=text, limit=limit)]
    asked, scored = words(text), []
    for item in await live(store, kind):
        if score := len(asked & words(json.dumps(item.value.get("content"), default=str))):
            scored.append((score, item.key))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [found for _, found in scored[:limit]]


def tool_name(kind: str) -> str:
    return f"manage_general_{kind}"


def request(kind: str, action: str, content: dict, key: str | None = None, before=None):
    """A LangChain human-in-the-loop `ActionRequest` for the general-memory tool."""
    args = {"action": action, "content": content}
    if key:
        args["id"] = key
    what = {"create": "Add", "update": "Change", "delete": "Remove"}[action]
    description = f"{what} a general {kind} item."
    if before is not None:
        description += f"\nNow: {json.dumps(before, default=str)}"
    return {"name": tool_name(kind), "args": args, "description": description}


EMPTY = {"", "none", "null", "n/a", "na", "nothing", "unknown", "-"}


def blank(content: dict) -> bool:
    """True when each text of `content` is empty or a placeholder such as `none`: a model
    writes such an item when it has nothing to save."""
    texts = [v for v in content.values() if isinstance(v, str)]
    return all(v.strip().strip(".").lower() in EMPTY for v in texts)


async def curate(
    store: BaseStore,
    model: BaseChatModel,
    kind: str,
    thread: str,
    candidates: list[str],
    evidence: dict,
    instructions: str,
) -> list[dict]:
    """LangMem's store manager edits draft copies of the `candidates` (keys of general items)
    with what `evidence` shows. Returns each edit as an approval request. It changes nothing in
    general memory, and a draft it leaves as it was makes no request."""
    from langmem import create_memory_store_manager

    namespace = draft_namespace(thread, kind)
    await clear(store, namespace)
    drafts: dict[str, dict] = {}
    for key in dict.fromkeys(candidates):
        if len(drafts) == DRAFT_LIMIT:
            break
        item = await store.aget(general_namespace(kind), key)
        if item is None:
            continue
        content = parse(kind, item.value["content"])
        await store.aput(namespace, key, value(kind, content))
        drafts[key] = content
    manager = create_memory_store_manager(
        model,
        schemas=[KINDS[kind]],
        instructions=instructions,
        enable_inserts=True,
        enable_deletes=True,
        namespace=namespace,
        store=store,
        query_limit=DRAFT_LIMIT,
    )
    try:
        await manager.ainvoke(
            {"messages": [HumanMessage(json.dumps(evidence, default=str))]}, config=ONE_ATTEMPT
        )
        found = await snapshot(store, namespace)
    finally:
        await clear(store, namespace)
    requests = []
    for key, content in found.items():
        try:
            content = parse(kind, content)
        except ValueError:
            continue
        if blank(content):
            log.warning("memory_blank_item_dropped", kind=kind, content=content)
            continue
        if key not in drafts:
            requests.append(request(kind, "create", content))
        elif content != drafts[key]:
            requests.append(request(kind, "update", content, key, drafts[key]))
    for key, before in drafts.items():
        if key not in found:
            requests.append(request(kind, "delete", before, key, before))
    return requests


def review_request(requests: list[dict]) -> dict:
    """The LangChain `HITLRequest` that the graph passes to `interrupt()`."""
    return {
        "action_requests": requests,
        "review_configs": [
            {"action_name": tool_name(k), "allowed_decisions": ["approve", "edit", "reject"]}
            for k in KINDS
            if any(r["name"] == tool_name(k) for r in requests)
        ],
    }


def decided(requests: list[dict], response) -> list[tuple[dict, dict | None]]:
    """(request, args to write or None) for each decision of a `HITLResponse`. An edit can
    change only the content, and a removal cannot be edited."""
    decisions = (response or {}).get("decisions", [])
    if len(decisions) != len(requests):
        raise ValueError(f"need {len(requests)} decisions, got {len(decisions)}")
    out = []
    for asked, decision in zip(requests, decisions, strict=True):
        kind = asked["name"].removeprefix("manage_general_")
        kind_of = decision.get("type")
        if kind_of == "reject":
            out.append((asked, None))
        elif kind_of == "approve":
            out.append((asked, asked["args"]))
        elif kind_of == "edit":
            edited = decision.get("edited_action") or {}
            if edited.get("name") != asked["name"] or asked["args"]["action"] == "delete":
                raise ValueError("an edit can change only the content of an add or a change")
            content = parse(kind, edited.get("args", {}).get("content"))
            out.append((asked, {**asked["args"], "content": content}))
        else:
            raise ValueError(f"unknown decision {kind_of!r}")
    return out


async def write(store: BaseStore, kind: str, args: dict, source: str) -> str | None:
    """Write one approved request with LangMem's `manage_memory` tool, so a general item has
    the same format as a session item. The old version of a changed or removed item goes to
    the archive first. Returns the key, or None when the item is gone already."""
    from langmem import create_manage_memory_tool

    action = args["action"]
    namespace = general_namespace(kind)
    tool = create_manage_memory_tool(
        namespace=namespace, schema=KINDS[kind], store=store, name=tool_name(kind)
    )
    if action in ("update", "delete"):
        old = await store.aget(namespace, args["id"])
        if old is None:
            return None
        await archive(store, kind, old, action, source)
    call = {"action": action}
    if action != "delete":
        call["content"] = parse(kind, args["content"])
    if action != "create":
        call["id"] = args["id"]
    reply = await tool.ainvoke(call)
    key = str(reply).rsplit(" ", 1)[-1]
    if action != "delete":
        await store.aput(namespace, key, value(kind, call["content"]))
    return key


async def cap(store: BaseStore, kind: str, limit: int, source: str) -> int:
    """Move the oldest general items above `limit` to the archive."""
    if limit <= 0:
        return 0
    found = await items(store, general_namespace(kind))
    for item in found[limit:]:
        await archive(store, kind, item, "cap", source)
        await store.adelete(general_namespace(kind), item.key)
    return max(len(found) - limit, 0)


async def freeze(store: BaseStore, name: str) -> dict[str, int]:
    """Copy the general items into a playbook, which eval uses unchanged."""
    if await store.alist_namespaces(prefix=("playbook", name), limit=1):
        raise ValueError(f"playbook {name} is already frozen")
    counts = {}
    for kind in KINDS:
        found = await live(store, kind)
        for item in found:
            await store.aput(playbook_namespace(name, kind), item.key, item.value)
        counts[kind] = len(found)
    return counts


async def namespaces(store: BaseStore, prefix: tuple[str, ...]) -> list[tuple[str, ...]]:
    found, offset = [], 0
    while page := await store.alist_namespaces(prefix=prefix, limit=100, offset=offset):
        found += page
        offset += len(page)
    return found


async def reindex(store: BaseStore) -> int:
    """Write the indexed items again, so the store embeds them with the current model."""
    count = 0
    for prefix in (("session",), ("general",), ("playbook",)):
        for namespace in await namespaces(store, prefix):
            for item in await items(store, namespace):
                await store.aput(namespace, item.key, item.value)
                count += 1
    return count


# Optimizing prompts (they are code, so a change is a proposal for a code review)


async def optimize_prompts(
    model: BaseChatModel,
    optimizer: str,
    current: dict[str, str],
    trajectories: list[tuple],
    instructions: str,
) -> dict[str, str]:
    """LangMem's multi-prompt optimizer reads the trajectories and their feedback. Returns
    agent -> new prompt, only for the prompts that it changed."""
    from langmem import create_multi_prompt_optimizer

    given = [
        {"name": n, "prompt": p, "update_instructions": instructions} for n, p in current.items()
    ]
    updated = await create_multi_prompt_optimizer(model, kind=optimizer).ainvoke(
        {"trajectories": trajectories, "prompts": given}
    )
    changed = {}
    for prompt in updated:
        name, text = prompt["name"], (prompt.get("prompt") or "").strip()
        if name in current and text and text != current[name].strip():
            changed[name] = text  # the optimizer returns an empty prompt when it changes nothing
    return changed


# Forget


async def forget_thread(store: BaseStore, thread: str) -> int:
    """Delete the session memory and drafts of one thread. General memory is not the thread's:
    a person approved it as general knowledge."""
    count = 0
    for prefix in (("session", thread), ("drafts", thread)):
        for namespace in await namespaces(store, prefix):
            count += await clear(store, namespace)
    return count
