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


@pytest.fixture
async def store(database):
    async with persistence(database) as (_, store):
        yield store


async def write(store, kind="semantic", content=FACT, action="create", id=None):
    args = {"action": action, "content": content, **({"id": id} if id else {})}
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
    assert await memory.live(store, "semantic") == []
    assert await memory.examples(store, "", "KEV EPSS", 5, indexed=False) == []
    assert await memory.similar(store, "semantic", FACT, 5, indexed=False) == []


async def test_examples_are_the_episodes_that_match_the_request(store):
    await write(store, "episodic", EPISODE)
    await write(store, "episodic", {**EPISODE, "observation": "A login problem."})
    found = await memory.examples(store, "", "Handle this refund request", 3, False)
    assert found == [EPISODE]
    assert await memory.examples(store, "", "Unrelated words", 3, False) == []


async def test_recall_gives_the_newest_first(store):
    for x in ("one", "two", "three"):
        await write(store, content={**FACT, "object": x})
    found = await memory.live(store, "semantic", limit=2)
    assert [i.value["content"]["object"] for i in found] == ["three", "two"]
    baseline = await memory.seed(store, "t1", found)
    assert [b["general"] for b in baseline.values()] == [i.key for i in found]
    assert all(len(k) == 36 for k in baseline)  # UUIDs, as the LangMem tools need


def test_changes_find_new_changed_and_deleted_facts():
    old, new, gone, mine = ({**FACT, "object": x} for x in ("old", "new", "gone", "mine"))
    baseline = {
        "k1": {"content": FACT, "general": "g1"},
        "k2": {"content": old, "general": "g2"},
        "k3": {"content": gone, "general": "g3"},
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
    assert rebased["k2"]["general"] == "g2" and rebased["k5"]["general"] is None


def test_review_replies_follow_the_langchain_human_in_the_loop_format():
    add = memory.request("semantic", "create", FACT)
    remove = memory.request("semantic", "delete", FACT, "k1", FACT)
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
    assert await memory.cap(store, "episodic", 2, "test") == 1
    left = await memory.listed(store, "episodic")
    assert sorted(v["content"]["observation"] for v in left.values()) == ["three", "two"]
    [old] = (await memory.listed(store, "episodic", archived=True)).values()
    assert old["content"]["observation"] == "one" and old["reason"] == "cap"


async def test_frozen_playbook_does_not_change(store):
    key = await write(store)
    await write(store, "episodic", EPISODE)
    assert await memory.freeze(store, "v1") == {"semantic": 1, "episodic": 1}
    await write(store, action="delete", id=key)
    assert [i.key for i in await memory.live(store, "semantic", "v1")] == [key]
    with pytest.raises(ValueError):
        await memory.freeze(store, "v1")


async def test_forget_a_thread_keeps_general_memory_and_other_threads(store):
    general = await write(store)
    for thread in ("t1", "t2"):
        await store.aput(memory.session_namespace(thread), "k", memory.value("semantic", OWNER))
    await store.aput(memory.draft_namespace("t2", "semantic"), "d", memory.value("semantic", FACT))
    assert await memory.forget_thread(store, "t2") == 2
    left = await memory.namespaces(store, ())
    assert sorted(left) == sorted([("general", "semantic"), ("session", "t1", "semantic")])
    assert list(await memory.listed(store, "semantic")) == [general]


async def test_a_memory_case_leaves_memory_as_it_found_it(store):
    from capstone import evaluation

    before = await write(store)
    await store.aput(memory.session_namespace("other"), "k", memory.value("semantic", OWNER))
    saved = await evaluation.take_memory(store)
    assert await memory.listed(store, "semantic") == {}
    await write(store, content=OWNER)  # what the case approved at its close
    await store.aput(memory.session_namespace("case"), "k", memory.value("semantic", FACT))
    await evaluation.put_memory(store, saved, ["case"])
    assert list(await memory.listed(store, "semantic")) == [before]
    left = await memory.namespaces(store, ())
    assert sorted(left) == sorted([("general", "semantic"), ("session", "other", "semantic")])


async def test_session_memory_copies_to_a_thread_with_no_history(store):
    from capstone import evaluation

    await store.aput(memory.session_namespace("case"), "k", memory.value("semantic", FACT))
    await evaluation.copy_session(store, "case", "case-memory-only")
    copied = await memory.snapshot(store, memory.session_namespace("case-memory-only"))
    assert copied == await memory.snapshot(store, memory.session_namespace("case"))
    assert copied


def test_a_memory_case_checks_its_general_memory_texts():
    from capstone.cases import memory_problems

    recall = {"question": "q", "expect": {"answer_contains": ["x"]}}
    assert memory_problems({"turns": ["t"], "general_excludes": ["CHG-1"], "recall": recall}) == []
    assert memory_problems({"general_contains": "rule", "recall": recall}) == [
        "memory.general_contains must be a list of texts"
    ]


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
    from capstone import evaluation

    model = ScriptedModel(
        script={
            "Classify": [{"reasoning": "r", "which": ["critic"]}],
            "GeneralResponse": [{"logic": "l", "update_prompt": True, "new_prompt": "Check."}],
        }
    )
    cases = [
        {"case_id": "d1", "split": "dev", "question": "q1", "expect": {"status": "done"}},
        {"case_id": "d2", "split": "dev", "question": "q2"},
    ]
    rows = [
        {"id": "d1", "passed": False, "failures": ["status"], "result": {"answer": "a"}},
        {"id": "d2", "passed": True, "failures": [], "result": {}},
    ]
    assert await evaluation.reflect(
        settings(workflow="conftest:Supervised"), model, rows, cases
    ) == {"critic": "Check."}
    trajectories = model.received[0][-1].content
    assert "q1" in trajectories and "q2" not in trajectories


class Topics(Embeddings):
    """A fake embedding model: one dimension for each topic word."""

    TOPICS = ("refund", "login", "owner", "policy")

    def embed_documents(self, texts):
        return [self.embed_query(t) for t in texts]

    def embed_query(self, text):
        return [float(text.lower().count(w)) + 0.01 for w in self.TOPICS]


async def test_with_a_vector_index_recall_finds_the_nearest_items(database):
    index = store_index(Index(embedding="fake", dims=4, fields=["content"]), Topics())
    async with persistence(database, index) as (_, store):
        await write(store, "episodic", {**EPISODE, "observation": "A login problem."})
        await write(store, "episodic", EPISODE)
        found = await memory.examples(store, "", "a refund", 1, indexed=True)
        near = await memory.similar(store, "episodic", EPISODE, 1, indexed=True)
        key = near[0][1]
        await write(store, "episodic", action="delete", id=key)
        archived = await store.asearch(("archive",), query="refund")
    assert found == [EPISODE]
    assert all(i.score is None for i in archived)  # the archive is not embedded


def test_a_placeholder_fact_is_blank():
    empty = {"subject": "none", "predicate": "None.", "object": "n/a", "context": None}
    assert memory.blank(empty)
    assert not memory.blank({**empty, "object": "keep a rollback plan for each upgrade"})
