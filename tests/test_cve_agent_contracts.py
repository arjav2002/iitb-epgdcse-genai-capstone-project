from capstone.modules.cve_intelligence.agent_contracts import (
    AGENT_CONTRACTS,
    get_agent_contract,
)


def test_all_seven_agents_are_defined():
    expected_agents = {
        "proposer",
        "threat_intel",
        "infra_sre",
        "business_owner",
        "compliance",
        "critic",
        "decider",
    }

    assert set(AGENT_CONTRACTS.keys()) == expected_agents


def test_every_agent_has_complete_contract():
    for agent_name, contract in AGENT_CONTRACTS.items():
        assert contract.name
        assert contract.purpose
        assert contract.responsibilities
        assert contract.required_inputs
        assert contract.expected_outputs
        assert contract.guardrails


def test_get_agent_contract():
    contract = get_agent_contract("threat_intel")

    assert contract.name == "Threat Intelligence Specialist"


def test_invalid_agent_name():
    try:
        get_agent_contract("invalid_agent")
        assert False, "Expected KeyError for invalid agent"
    except KeyError:
        pass
