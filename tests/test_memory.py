import pytest
from conftest import ScriptedModel
from langchain_core.messages import HumanMessage

from capstone import memory
from capstone.runtime import persistence

FACT = {"subject": "KEV", "predicate": "is checked before", "object": "EPSS", "context": None}
EPISODE = {
    "observation": "A refund request.",
    "thoughts": "The policy was not cited.",
    "action": "Answered.",
    "result": "The critic objected.",
}


@pytest.fixture
async def store(tmp_path):
    async with persistence(str(tmp_path / "m.sqlite")) as (_, store):
        yield store


async def approved(store, kind="semantic", content=FACT, tenant=None) -> str:
    key = await memory.propose(store, kind, content, "c", tenant)
    await memory.review(store, kind, key, True, "r", "ok")
    return key


async def test_proposals_need_review_and_only_approved_ones_are_in_use(store):
    good = await memory.propose(store, "semantic", FACT, "c1")
    bad = await memory.propose(store, "semantic", {**FACT, "object": "nothing"}, "c2")
    assert await memory.in_use(store, "semantic", "", None) == {}
    await memory.review(store, "semantic", good, True, "reviewer", "It is true.")
    await memory.review(store, "semantic", bad, False, "reviewer", "It is wrong.")
    assert list(await memory.in_use(store, "semantic", "", None)) == [good]
    rejected = await memory.listed(store, "semantic", status="rejected")
    assert rejected[bad]["reason"] == "It is wrong."
    with pytest.raises(memory.NotPending):
        await memory.review(store, "semantic", good, False, "reviewer", "again")


async def test_content_must_fit_the_kind(store):
    with pytest.raises(ValueError):
        await memory.propose(store, "semantic", {"text": "Not a triple."}, "c")
    with pytest.raises(KeyError):
        await memory.propose(store, "profile", FACT, "c")


async def test_a_reviewer_can_edit_a_pending_proposal(store):
    key = await memory.propose(store, "procedural", {"agent": "critic", "prompt": "Check."}, "c")
    edited = await memory.edit(
        store, "procedural", key, {"agent": "critic", "prompt": "Check the sources."}, "lead"
    )
    assert edited["status"] == "pending" and edited["edited_by"] == "lead"
    assert edited["proposed_content"] == {"agent": "critic", "prompt": "Check."}
    with pytest.raises(ValueError):
        await memory.edit(store, "procedural", key, {"agent": "critic"}, "lead")
    await memory.review(store, "procedural", key, True, "lead", "ok")
    [(_, value)] = (await memory.prompts(store, "", None)).values()
    assert value["content"]["prompt"] == "Check the sources."
    with pytest.raises(memory.NotPending):
        await memory.edit(store, "procedural", key, {"agent": "critic", "prompt": "x"}, "lead")


async def test_the_newest_approved_prompt_of_an_agent_is_in_use(store):
    first = await approved(store, "procedural", {"agent": "planner", "prompt": "One."})
    change = await memory.propose(
        store, "procedural", {"agent": "planner", "prompt": "Two."}, "c", replaces=first
    )
    await memory.review(store, "procedural", change, True, "r", "ok")
    active = await memory.prompts(store, "", None)
    assert active["planner"][0] == change
    assert (await memory.listed(store, "procedural"))[first]["status"] == "superseded"


async def test_frozen_playbook_does_not_change(store):
    await approved(store)
    await approved(store, "episodic", EPISODE)
    assert await memory.freeze(store, "v1") == {"semantic": 1, "episodic": 1, "procedural": 0}
    await approved(store, content={**FACT, "object": "CVSS"})
    assert len(await memory.general_facts(store, "v1", 20)) == 1
    assert len(await memory.general_facts(store, "", 20)) == 2
    with pytest.raises(ValueError):
        await memory.freeze(store, "v1")


async def test_items_can_be_deleted(store):
    key = await memory.propose(store, "semantic", FACT, "c1")
    await memory.delete(store, "semantic", key)
    assert await memory.listed(store, "semantic") == {}


async def test_a_tenant_sees_shared_items_and_its_own_only(store):
    for agent_prompt, tenant in [("Shared.", None), ("For a.", "a"), ("For b.", "b")]:
        content = {"agent": "planner", "prompt": agent_prompt}
        await approved(store, "procedural", content, tenant)
    prompt = lambda found: found["planner"][1]["content"]["prompt"]  # noqa: E731
    assert prompt(await memory.prompts(store, "", "a")) == "For a."
    assert prompt(await memory.prompts(store, "", None)) == "Shared."
    assert len(await memory.listed(store, "procedural")) == 3
    assert len(await memory.listed(store, "procedural", tenant="b")) == 2
    assert await memory.freeze(store, "a-v1", "a") == {
        "semantic": 0,
        "episodic": 0,
        "procedural": 2,
    }
    assert prompt(await memory.prompts(store, "a-v1", "a")) == "For a."


async def test_examples_are_the_episodes_that_match_the_request(store):
    await approved(store, "episodic", EPISODE)
    await approved(store, "episodic", {**EPISODE, "observation": "A login problem."})
    assert await memory.examples(store, "", None, "Handle this refund request", 3) == [EPISODE]
    assert await memory.examples(store, "", None, "Unrelated words", 3) == []


def test_changes_find_new_changed_and_deleted_memories():
    old, new, gone, mine = ({**FACT, "object": x} for x in ("old", "new", "gone", "mine"))
    baseline = {
        "k1": {"content": FACT, "general_id": "g1"},
        "k2": {"content": old, "general_id": "g2"},
        "k3": {"content": gone, "general_id": "g3"},
        "k4": {"content": mine, "general_id": None},
    }
    now = {"k1": FACT, "k2": new, "k4": {**mine, "context": "edited"}, "k5": OWNER}
    assert memory.changes(baseline, now) == {
        "new_facts": [{**mine, "context": "edited"}, OWNER],
        "changed_general_facts": [{"before": old, "after": new}],
        "deleted_general_facts": [gone],
    }
    assert memory.touched(baseline, now) == ["g2", "g3"]
    rebased = memory.rebase(baseline, now)
    assert not any(memory.changes(rebased, now).values())
    assert rebased["k2"]["general_id"] == "g2" and rebased["k5"]["general_id"] is None


OWNER = {"subject": "team A", "predicate": "owns", "object": "host-7", "context": None}


async def test_a_session_starts_with_the_newest_general_facts(store):
    for x in ("one", "two", "three"):
        await approved(store, content={**FACT, "object": x})
    facts = await memory.general_facts(store, "", 2)
    baseline = await memory.seed(store, ("memories", "u", "t"), facts)
    assert len(baseline) == 2
    assert {v["general_id"] for v in baseline.values()} == set(facts)
    assert all(len(k) == 36 for k in baseline)  # UUIDs, as the LangMem tools need


async def test_a_tenant_proposal_cannot_take_a_shared_item_out_of_use(store):
    shared = await approved(store)
    change = await memory.propose(
        store, "semantic", {**FACT, "object": "a"}, "c", tenant="a", replaces=shared
    )
    await memory.review(store, "semantic", change, True, "r", "ok")
    assert (await memory.listed(store, "semantic"))[shared]["status"] == "approved"


@pytest.mark.parametrize(
    ("which", "new_prompt", "proposed"),
    [(["planner"], "Plan with care.", 1), (["critic"], "", 0), ([], "", 0)],
)
async def test_the_optimizer_proposes_only_changed_prompts(store, which, new_prompt, proposed):
    model = ScriptedModel(
        script={
            "Classify": [{"reasoning": "r", "which": which}],
            "GeneralResponse": [
                {"logic": "l", "update_prompt": bool(new_prompt), "new_prompt": new_prompt}
            ],
        }
    )
    keys = await memory.improve_prompts(
        store,
        model,
        "prompt_memory",
        {"planner": "Plan.", "critic": "Check."},
        [([HumanMessage("q")], "The plan missed a step.")],
        "Make small changes.",
        None,
        source="c",
    )
    assert len(keys) == proposed
    for key in keys:
        proposal = (await memory.listed(store, "procedural", status="pending"))[key]
        assert proposal["content"] == {"agent": "planner", "prompt": "Plan with care."}


async def test_a_tenant_prompt_change_does_not_replace_the_shared_prompt(store):
    shared = await approved(store, "procedural", {"agent": "planner", "prompt": "Plan."})
    model = ScriptedModel(
        script={
            "Classify": [{"reasoning": "r", "which": ["planner"]}],
            "GeneralResponse": [{"logic": "l", "update_prompt": True, "new_prompt": "For a."}],
        }
    )
    [key] = await memory.improve_prompts(
        store,
        model,
        "prompt_memory",
        {"planner": "Plan in code.", "critic": "Check."},
        [([HumanMessage("q")], "bad")],
        "Make small changes.",
        "a",
        source="c",
    )
    proposal = (await memory.listed(store, "procedural"))[key]
    assert proposal["tenant"] == "a" and "replaces" not in proposal
    assert model.received[0][-1].content.count("Plan.") >= 1  # it started from the shared prompt
    await memory.review(store, "procedural", key, True, "r", "ok")
    assert (await memory.prompts(store, "", "a"))["planner"][0] == key
    assert (await memory.prompts(store, "", "b"))["planner"][0] == shared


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
    [key] = await evaluation.reflect(engine, model, rows, cases)
    proposal = (await memory.listed(store, "procedural"))[key]
    assert proposal["content"] == {"agent": "critic", "prompt": "Check."}
    assert proposal["source"] == "eval:dev"
    trajectories = model.received[0][-1].content
    assert "q1" in trajectories and "q2" not in trajectories
