import pytest

from capstone import memory
from capstone.runtime import persistence
from capstone.schemas import Lesson


@pytest.fixture
async def store(tmp_path):
    async with persistence(str(tmp_path / "m.sqlite")) as (_, store):
        yield store


async def test_lessons_need_review_and_apply_only_when_relevant(store):
    good = await memory.propose(
        store, Lesson(text="Cite the policy.", applies_when=["refund"]), "c1"
    )
    bad = await memory.propose(store, Lesson(text="Skip checks.", applies_when=["refund"]), "c2")
    assert await memory.relevant(store, "A refund request", "", 3) == []
    await memory.review(store, good, True, "reviewer", "It fixes the failure.")
    await memory.review(store, bad, False, "reviewer", "It removes a safety check.")
    assert await memory.relevant(store, "A refund request", "", 3) == ["Cite the policy."]
    assert await memory.relevant(store, "A login problem", "", 3) == []
    rejected = await memory.listed(store, status="rejected")
    assert rejected[bad]["reason"] == "It removes a safety check."


async def test_frozen_playbook_does_not_change(store):
    first = await memory.propose(store, Lesson(text="One.", applies_when=["x"]), "c1")
    await memory.review(store, first, True, "r", "ok")
    assert await memory.freeze(store, "v1") == 1
    later = await memory.propose(store, Lesson(text="Two.", applies_when=["x"]), "c2")
    await memory.review(store, later, True, "r", "ok")
    assert await memory.relevant(store, "x", "v1", 3) == ["One."]
    with pytest.raises(ValueError):
        await memory.freeze(store, "v1")


async def test_lessons_can_be_deleted(store):
    key = await memory.propose(store, Lesson(text="One.", applies_when=["x"]), "c1")
    await memory.delete(store, key)
    assert await memory.listed(store) == {}


async def test_a_tenant_sees_shared_lessons_and_its_own_only(store):
    keys = [
        await memory.propose(store, Lesson(text=text, applies_when=["x"]), "c", tenant)
        for text, tenant in [("Shared.", None), ("For a.", "a"), ("For b.", "b")]
    ]
    for key in keys:
        await memory.review(store, key, True, "r", "ok")
    assert sorted(await memory.relevant(store, "x", "", 5, "a")) == ["For a.", "Shared."]
    assert await memory.relevant(store, "x", "", 5) == ["Shared."]
    assert len(await memory.listed(store)) == 3
    assert len(await memory.listed(store, tenant="b")) == 2
    assert await memory.freeze(store, "a-v1", "a") == 2
    assert sorted(await memory.relevant(store, "x", "a-v1", 5, "a")) == ["For a.", "Shared."]


def test_changes_find_new_changed_and_deleted_memories():
    baseline = {
        "k1": {"content": "Kept.", "general_id": "g1"},
        "k2": {"content": "Old.", "general_id": "g2"},
        "k3": {"content": "Gone.", "general_id": "g3"},
        "k4": {"content": "Mine.", "general_id": None},
    }
    now = {"k1": "Kept.", "k2": "New.", "k4": "Mine, edited.", "k5": "Fresh."}
    assert memory.changes(baseline, now) == {
        "new_memories": ["Mine, edited.", "Fresh."],
        "changed_general_lessons": [{"general_id": "g2", "before": "Old.", "after": "New."}],
        "deleted_general_lessons": [{"general_id": "g3", "text": "Gone."}],
    }
    rebased = memory.rebase(baseline, now)
    assert memory.changes(rebased, now) == {
        "new_memories": [],
        "changed_general_lessons": [],
        "deleted_general_lessons": [],
    }
    assert rebased["k2"]["general_id"] == "g2" and rebased["k5"]["general_id"] is None


async def test_a_session_starts_with_the_newest_general_lessons(store):
    for text in ("One.", "Two.", "Three."):
        key = await memory.propose(store, Lesson(text=text, applies_when=["x"]), "c")
        await memory.review(store, key, True, "r", "ok")
    lessons = await memory.general_lessons(store, "", 2)
    baseline = await memory.seed(store, ("memories", "u", "t"), lessons)
    assert len(baseline) == 2
    assert {v["general_id"] for v in baseline.values()} == set(lessons)
    assert all(len(k) == 36 for k in baseline)  # UUIDs, as the LangMem tools need


async def test_a_tenant_proposal_cannot_take_a_shared_lesson_out_of_use(store):
    shared = await memory.propose(store, Lesson(text="Shared.", applies_when=["x"]), "c")
    await memory.review(store, shared, True, "r", "ok")
    change = await memory.propose(
        store, Lesson(text="For a.", applies_when=["x"]), "c", tenant="a", replaces=shared
    )
    await memory.review(store, change, True, "r", "ok")
    assert (await store.aget(memory.LESSONS, shared)).value["status"] == "approved"
