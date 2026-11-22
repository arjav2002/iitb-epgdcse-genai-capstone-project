import pytest
from conftest import ScriptedModel
from langchain_core.embeddings import Embeddings
from langchain_core.messages import HumanMessage

from capstone import memory
from capstone.runtime import persistence, store_index
from capstone.settings import Index

FACT = {"subject": "KEV", "predicate": "is checked before", "object": "EPSS", "context": None}
OWNER = {"subject": "team A", "predicate": "owns", "object": "host-7", "context": None}
EPISODE = {
    "observation": "A refund request.",
    "thoughts": "The policy was not cited.",
    "action": "Answered.",
    "result": "The critic objected.",
}
SHARED = memory.SHARED


@pytest.fixture
async def store(tmp_path):
    async with persistence(str(tmp_path / "m.sqlite")) as (_, store):
        yield store


async def write(store, kind="semantic", content=FACT, scope=SHARED, action="create", id=None):
    args = {"action": action, "scope": scope, "content": content, **({"id": id} if id else {})}
    return await memory.write(store, kind, args, "test")


async def test_a_general_item_has_the_langmem_format_and_store_times(store):
    key = await write(store)
    item = await store.aget(memory.general_namespace("semantic"), key)
    assert item.value == {"kind": "Triple", "content": FACT}
    assert item.created_at is not None and item.updated_at is not None


async def test_content_must_fit_the_kind(store):
    with pytest.raises(ValueError):
        await write(store, content={"subject": "only"})
    with pytest.raises(KeyError):
        memory.parse("procedural", FACT)


async def test_a_change_or_removal_keeps_the_old_version_in_the_archive(store):
    key = await write(store)
    changed = {**FACT, "object": "CVSS"}
    assert await write(store, content=changed, action="update", id=key) == key
    assert (await memory.listed(store, "semantic"))[key]["content"] == changed
    await write(store, action="delete", id=key)
    assert await memory.listed(store, "semantic") == {}
    archived = await memory.listed(store, "semantic", archived=True)
    by_reason = {v["reason"]: v for v in archived.values()}
    assert by_reason["update"]["content"] == FACT and by_reason["delete"]["content"] == changed
    assert {v["id"] for v in archived.values()} == {key}
    assert await write(store, action="delete", id=key) is None  # gone already


async def test_no_agent_search_reaches_the_archive(store):
    key = await write(store)
    await write(store, action="delete", id=key)
    assert await memory.live(store, "semantic", "a") == []
    assert await memory.examples(store, "", None, "KEV EPSS", 5, indexed=False) == []
    assert await memory.similar(store, "semantic", None, FACT, 5, indexed=False) == []
    assert memory.SESSION_FACTS[0] == "session"


async def test_a_tenant_sees_shared_items_and_its_own_only(store):
    await write(store, content={**FACT, "object": "shared"})
    await write(store, content={**FACT, "object": "a"}, scope="a")
    await write(store, content={**FACT, "object": "b"}, scope="b")
    seen = {i.value["content"]["object"] for _, i in await memory.live(store, "semantic", "a")}
    assert seen == {"shared", "a"}
    assert {s for s, _ in await memory.live(store, "semantic", None)} == {SHARED}
    with pytest.raises(ValueError):
        memory.scope_of(SHARED)


async def test_examples_are_the_episodes_that_match_the_request(store):
    await write(store, "episodic", EPISODE)
    await write(store, "episodic", {**EPISODE, "observation": "A login problem."})
    found = await memory.examples(store, "", None, "Handle this refund request", 3, False)
    assert found == [EPISODE]
    assert await memory.examples(store, "", None, "Unrelated words", 3, False) == []


async def test_recall_gives_the_newest_first(store):
    for x in ("one", "two", "three"):
        await write(store, content={**FACT, "object": x})
    found = await memory.live(store, "semantic", None, limit=2)
    assert [i.value["content"]["object"] for _, i in found] == ["three", "two"]
    baseline = await memory.seed(store, "t1", found)
    assert [b["general"] for b in baseline.values()] == [[SHARED, i.key] for _, i in found]
    assert all(len(k) == 36 for k in baseline)  # UUIDs, as the LangMem tools need


def test_changes_find_new_changed_and_deleted_facts():
    old, new, gone, mine = ({**FACT, "object": x} for x in ("old", "new", "gone", "mine"))
    baseline = {
        "k1": {"content": FACT, "general": [SHARED, "g1"]},
        "k2": {"content": old, "general": [SHARED, "g2"]},
        "k3": {"content": gone, "general": ["a", "g3"]},
        "k4": {"content": mine, "general": None},
    }
    now = {"k1": FACT, "k2": new, "k4": {**mine, "context": "edited"}, "k5": OWNER}
    assert memory.changes(baseline, now) == {
        "new_facts": [{**mine, "context": "edited"}, OWNER],
        "changed_general_facts": [{"before": old, "after": new}],
        "deleted_general_facts": [gone],
    }
    rebased = memory.rebase(baseline, now)
    assert not any(memory.changes(rebased, now).values())
    assert rebased["k2"]["general"] == [SHARED, "g2"] and rebased["k5"]["general"] is None


def test_review_replies_follow_the_langchain_human_in_the_loop_format():
    add = memory.request("semantic", "create", SHARED, FACT)
    remove = memory.request("semantic", "delete", SHARED, FACT, "k1", FACT)
    asked = memory.review_request([add, remove])
    assert asked["review_configs"] == [
        {
            "action_name": "manage_general_semantic",
            "allowed_decisions": ["approve", "edit", "reject"],
        }
    ]
    edited = {**FACT, "object": "CVSS"}
    edit = {"type": "edit", "edited_action": {"name": add["name"], "args": {"content": edited}}}
    out = memory.decided([add, remove], {"decisions": [edit, {"type": "reject"}]})
    assert out == [(add, {**add["args"], "content": edited}), (remove, None)]
    bad = [
        {"decisions": [{"type": "approve"}]},
        {"decisions": [{"type": "approve"}, {**edit, "edited_action": edit["edited_action"]}]},
        {"decisions": [{"type": "maybe"}, {"type": "approve"}]},
        {"decisions": [{**edit, "edited_action": {"name": add["name"], "args": {}}}] * 2},
    ]
    for response in bad:
        with pytest.raises(ValueError):
            memory.decided([add, remove], response)


async def test_the_episode_cap_moves_the_oldest_to_the_archive(store):
    for x in ("one", "two", "three"):
        await write(store, "episodic", {**EPISODE, "observation": x})
    assert await memory.cap(store, "episodic", SHARED, 2, "test") == 1
    left = await memory.listed(store, "episodic")
    assert sorted(v["content"]["observation"] for v in left.values()) == ["three", "two"]
    [old] = (await memory.listed(store, "episodic", archived=True)).values()
    assert old["content"]["observation"] == "one" and old["reason"] == "cap"


async def test_frozen_playbook_does_not_change(store):
    key = await write(store)
    await write(store, "episodic", EPISODE, scope="a")
    assert await memory.freeze(store, "v1", "a") == {"semantic": 1, "episodic": 1}
    await write(store, action="delete", id=key)
    assert [i.key for _, i in await memory.live(store, "semantic", "a", "v1")] == [key]
    with pytest.raises(ValueError):
        await memory.freeze(store, "v1")


async def test_forget_keeps_shared_items_and_other_tenants(store):
    shared = await write(store)
    own = await write(store, scope="a")
    await write(store, scope="b")
    await write(store, content={**FACT, "object": "x"}, scope="a", action="update", id=own)
    for thread, tenant in (("t1", "a"), ("t2", "b")):
        await memory.register(store, tenant, thread)
        await store.aput(memory.session_namespace(thread), "k", memory.value("semantic", OWNER))
    await store.aput(("actions", "a"), "sha", {"result": 1})
    assert await memory.tenant_threads(store, "a") == ["t1"]
    assert await memory.forget_thread(store, "t2") == 1
    assert await memory.tenant_threads(store, "b") == []
    await memory.forget_tenant(store, "a", ("actions", "a"))
    left = await memory.namespaces(store, ())
    assert left == [("general", SHARED, "semantic"), ("general", "b", "semantic")]
    assert list(await memory.listed(store, "semantic")) == [shared]


@pytest.mark.parametrize(
    ("which", "new_prompt", "proposed"),
    [(["planner"], "Plan with care.", {"planner": "Plan with care."}), (["critic"], "", {})],
)
async def test_the_optimizer_proposes_only_changed_prompts(which, new_prompt, proposed):
    model = ScriptedModel(
        script={
            "Classify": [{"reasoning": "r", "which": which}],
            "GeneralResponse": [
                {"logic": "l", "update_prompt": bool(new_prompt), "new_prompt": new_prompt}
            ],
        }
    )
    changed = await memory.optimize_prompts(
        model,
        "prompt_memory",
        {"planner": "Plan.", "critic": "Check."},
        [([HumanMessage("q")], "The plan missed a step.")],
        "Make small changes.",
    )
    assert changed == proposed


async def test_eval_reflect_proposes_prompt_changes_from_failed_dev_cases(store, settings):
    from types import SimpleNamespace

    from capstone import evaluation

    model = ScriptedModel(
        script={
            "Classify": [{"reasoning": "r", "which": ["critic"]}],
            "GeneralResponse": [{"logic": "l", "update_prompt": True, "new_prompt": "Check."}],
        }
    )
    engine = SimpleNamespace(settings=settings(graph="single"), store=store)
    cases = [
        {"id": "d1", "split": "dev", "request": "q1", "expect": {"status": "done"}},
        {"id": "d2", "split": "dev", "request": "q2"},
    ]
    rows = [
        {"id": "d1", "passed": False, "failures": ["status"], "result": {"answer": "a"}},
        {"id": "d2", "passed": True, "failures": [], "result": {}},
    ]
    assert await evaluation.reflect(engine, model, rows, cases) == {"critic": "Check."}
    trajectories = model.received[0][-1].content
    assert "q1" in trajectories and "q2" not in trajectories


class Topics(Embeddings):
    """A fake embedding model: one dimension for each topic word."""

    TOPICS = ("refund", "login", "owner", "policy")

    def embed_documents(self, texts):
        return [self.embed_query(t) for t in texts]

    def embed_query(self, text):
        return [float(text.lower().count(w)) + 0.01 for w in self.TOPICS]


async def test_with_a_vector_index_recall_finds_the_nearest_items(tmp_path):
    index = store_index(Index(embedding="fake", dims=4, fields=["content"]), Topics())
    async with persistence(str(tmp_path / "v.sqlite"), index) as (_, store):
        await write(store, "episodic", {**EPISODE, "observation": "A login problem."})
        await write(store, "episodic", EPISODE)
        found = await memory.examples(store, "", None, "a refund", 1, indexed=True)
        near = await memory.similar(store, "episodic", None, EPISODE, 1, indexed=True)
        key = near[0][1]
        await write(store, "episodic", action="delete", id=key)
        archived = await store.asearch(("archive",), query="refund")
    assert found == [EPISODE]
    assert all(i.score is None for i in archived)  # the archive is not embedded
