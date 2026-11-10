from pathlib import Path

import pytest
from conftest import seed
from pydantic import ValidationError

from capstone.core.config import GraphNode, Settings, load_settings
from capstone.core.runtime import create_runtime
from capstone.core.security import DomainError, canonical_hash
from capstone.modules.deliberation.models.decision import ReviewRequest
from capstone.modules.deliberation.services.providers import MockProvider


async def approve(runtime, case):
    return await runtime.review(
        "local",
        case.id,
        ReviewRequest(action="approve", payload_hash=case.payload_hash, reason="Wiring test only."),
        "reviewer",
    )


async def test_interrupt_approval_and_memory(runtime):
    pending = await runtime.run("local", "case")
    assert pending.status == "awaiting_review"
    assert pending.payload.status == "READY"
    assert not runtime.repository.records
    complete = await approve(runtime, pending)
    assert complete.status == "recorded"
    assert len(runtime.repository.records) == 1
    assert len(await runtime.memory("local", tags={"scope": "wiring"})) == 1
    assert not await runtime.memory("other", tags={"scope": "wiring"})
    assert not await runtime.memory("local", tags={"scope": "unrelated"})
    assert (await runtime.run("local", "case")).record_id == complete.record_id
    logs = await runtime.repository.events("local", "case")
    writes = [event for event in logs if event.kind == "tool_call" and event.node == "action"]
    assert writes[0].data["arguments"]["approval_token"] == "[redacted]"


async def test_no_evidence_cannot_be_approved(settings):
    async with create_runtime(settings, memory=True) as runtime:
        await seed(runtime, evidence=False)
        pending = await runtime.run("local", "case")
        assert pending.payload.status == "NEEDS_EVIDENCE"
        with pytest.raises(DomainError, match="cannot pass"):
            await approve(runtime, pending)
        assert not runtime.repository.records


async def test_no_domain_policy_is_honest(settings):
    settings.rules = []
    async with create_runtime(settings, memory=True) as runtime:
        await seed(runtime)
        assert (await runtime.run("local", "case")).payload.status == "NEEDS_EVIDENCE"


async def test_edit_rechecks_and_requires_new_approval(runtime):
    pending = await runtime.run("local", "case")
    edit = pending.payload.model_copy(deep=True)
    edit.ranking.reverse()
    changed = await runtime.review(
        "local",
        "case",
        ReviewRequest(
            action="edit",
            payload_hash=pending.payload_hash,
            reason="Review the other option.",
            edited_payload=edit,
        ),
        "reviewer",
    )
    assert changed.status == "awaiting_review"
    assert changed.payload.status == "BLOCKED"
    assert changed.payload_hash != pending.payload_hash
    assert not runtime.repository.records
    with pytest.raises(DomainError, match="current pending"):
        await runtime.review(
            "local",
            "case",
            ReviewRequest(action="approve", payload_hash=pending.payload_hash, reason="Stale."),
            "reviewer",
        )


async def test_reject_has_no_side_effect(runtime):
    pending = await runtime.run("local", "case")
    result = await runtime.review(
        "local",
        "case",
        ReviewRequest(action="reject", payload_hash=pending.payload_hash, reason="Not ready."),
        "reviewer",
    )
    assert result.status == "rejected"
    assert result.feedback == "Not ready."
    assert not runtime.repository.records
    assert not await runtime.memory("local")


async def test_memory_is_optional(settings):
    settings.features.memory = False
    async with create_runtime(settings, memory=True) as runtime:
        await seed(runtime)
        pending = await runtime.run("local", "case")
        assert (await approve(runtime, pending)).status == "recorded"
        assert runtime.store is None
        with pytest.raises(DomainError, match="disabled"):
            await runtime.memory("local")


async def test_editable_graph_and_new_role(settings):
    settings.agents["custom"] = settings.agents["evidence"].model_copy(
        update={"task": "Review the evidence.", "tools": []}
    )
    settings.graph.nodes[1].next = "extra_review"
    settings.graph.nodes.insert(
        2, GraphNode(name="extra_review", kind="agent", agent="custom", next="proposer")
    )
    config = Settings.model_validate(settings.model_dump())
    async with create_runtime(config, memory=True) as runtime:
        await seed(runtime)
        assert (await runtime.run("local", "case")).status == "awaiting_review"
        events = await runtime.repository.events("local", "case")
        assert any(event.node == "extra_review" for event in events)
        checkpoint = await runtime.graph.aget_state(runtime._config("local", "case"))
        assert "custom" in checkpoint.values["outputs"]


async def test_graph_rejects_approval_bypass(settings):
    settings.graph.nodes[0].next = "action"
    with pytest.raises(ValidationError, match="bypasses"):
        Settings.model_validate(settings.model_dump())


async def test_graph_rejects_unknown_edges(settings):
    settings.graph.nodes[0].next = "missing"
    with pytest.raises(ValidationError, match="Unknown graph target"):
        Settings.model_validate(settings.model_dump())


async def test_simulation_cannot_write(settings):
    settings.features.simulation = True
    settings.features.contracts = False
    async with create_runtime(settings, memory=True) as runtime:
        await seed(runtime)
        record = await runtime.run("local", "case")
        assert record.status == "simulation_complete"
        assert not runtime.repository.records


async def test_revision_loop_is_bounded(runtime):
    class RevisingProvider(MockProvider):
        async def turn(self, role, settings, context):
            result = await super().turn(role, settings, context)
            if role == "decider":
                result.final.request_revision = True
            return result

    runtime.provider = RevisingProvider()
    pending = await runtime.run("local", "case")
    assert pending.payload.round_count == runtime.settings.max_rounds
    assert pending.payload.status == "NEEDS_EVIDENCE"
    assert not runtime.repository.records


async def test_critic_contract_has_bounded_model_correction(runtime):
    class CorrectingCritic(MockProvider):
        attempts = 0

        async def turn(self, role, settings, context):
            result = await super().turn(role, settings, context)
            if role == "critic":
                self.attempts += 1
                result.final.no_substantiated_flaw = self.attempts > 1
            return result

    runtime.provider = CorrectingCritic()
    pending = await runtime.run("local", "case")
    assert pending.payload.status == "READY"
    assert runtime.provider.attempts == 2
    events = await runtime.repository.events("local", "case")
    assert any(event.kind == "agent_validation_error" for event in events)
    assert not runtime.repository.records


async def test_uncorrected_critic_cannot_proceed(runtime):
    class InvalidCritic(MockProvider):
        attempts = 0

        async def turn(self, role, settings, context):
            result = await super().turn(role, settings, context)
            if role == "critic":
                self.attempts += 1
                result.final.no_substantiated_flaw = False
            return result

    runtime.provider = InvalidCritic()
    with pytest.raises(DomainError, match="turn budget"):
        await runtime.run("local", "case")
    assert runtime.provider.attempts == runtime.settings.agent_turns
    assert not runtime.repository.records


async def test_budget_failure_does_not_write(runtime):
    runtime.settings.tool_budget = 1
    pending = await runtime.run("local", "case")
    with pytest.raises(DomainError, match="exhausted"):
        await approve(runtime, pending)
    assert not runtime.repository.records


async def test_tenant_scope(runtime):
    with pytest.raises(DomainError, match="not available"):
        await runtime.run("other", "case")


def test_overlay_config():
    docker = load_settings(Path("configs") / "docker.toml")
    assert docker.transport == "http"
    assert len(docker.graph.nodes) == len(load_settings().graph.nodes)


async def test_hash_is_canonical(runtime):
    pending = await runtime.run("local", "case")
    data = pending.payload.model_dump(mode="json")
    reordered = dict(reversed(list(data.items())))
    assert canonical_hash(pending.payload) == canonical_hash(
        type(pending.payload).model_validate(reordered)
    )
    changed = pending.payload.model_copy(deep=True)
    changed.residual_risks.append("Changed.")
    assert canonical_hash(changed) != canonical_hash(pending.payload)
