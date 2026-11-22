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
