import pytest
from conftest import seed

from capstone.core.config import Settings
from capstone.core.runtime import create_runtime
from capstone.modules.deliberation.models.decision import ReviewRequest


async def test_all_agent_node_and_contract_names_can_change(settings):
    agents = {
        "proposer": "draft-writer",
        "evidence": "source-checker",
        "risk": "risk-checker",
        "feasibility": "delivery-checker",
        "critic": "challenge-checker",
        "decider": "option-ranker",
    }
    nodes = {node.name: f"step-{index}" for index, node in enumerate(settings.graph.nodes)}
    contracts = {name: f"contract-{index}" for index, name in enumerate(settings.contracts)}
    data = settings.model_dump()
    data["contracts"] = {contracts[name]: value for name, value in data["contracts"].items()}
    renamed = {}
    for name, agent in data["agents"].items():
        if agent["contract"] is not None:
            agent["contract"] = contracts[agent["contract"]]
        renamed[agents[name]] = agent
    data["agents"] = renamed
    data["graph"]["start"] = nodes[data["graph"]["start"]]
    data["graph"]["required_contracts"] = [
        contracts[name] for name in data["graph"]["required_contracts"]
    ]
    for node in data["graph"]["nodes"]:
        node["name"] = nodes[node["name"]]
        if node["agent"] is not None:
            node["agent"] = agents[node["agent"]]
        if node["agents"] is not None:
            node["agents"] = [agents[name] for name in node["agents"]]
        if node["next"] is not None:
            node["next"] = nodes.get(node["next"], node["next"])
        node["routes"] = {key: nodes.get(value, value) for key, value in node["routes"].items()}
    config = Settings.model_validate(data)
    async with create_runtime(config, memory=True) as runtime:
        await seed(runtime)
        pending = await runtime.run("local", "case")
        assert pending.payload.status == "READY"
        complete = await runtime.review(
            "local",
            "case",
            ReviewRequest(
                action="approve", payload_hash=pending.payload_hash, reason="Rename test."
            ),
            "test-reviewer",
        )
        assert complete.status == "recorded"
        events = await runtime.repository.events("local", "case")
        called = {event.node for event in events if event.kind == "model_call"}
        assert called == set(agents.values())
        completed = {event.node for event in events if event.kind == "node_completed"}
        assert completed == set(nodes.values())


async def test_group_membership_is_configuration(settings):
    group = next(node for node in settings.graph.nodes if node.kind == "agents")
    group.agents = ["evidence"]
    async with create_runtime(settings, memory=True) as runtime:
        await seed(runtime)
        pending = await runtime.run("local", "case")
        assert pending.payload.status == "READY"
        called = {
            event.node
            for event in await runtime.repository.events("local", "case")
            if event.kind == "model_call"
        }
        assert called == {"proposer", "evidence", "critic", "decider"}


async def test_unknown_output_validator_is_rejected(settings):
    settings.contracts["challenge"].validators = ["undefined-check"]
    with pytest.raises(ValueError, match="output validator"):
        async with create_runtime(settings, memory=True):
            pass
