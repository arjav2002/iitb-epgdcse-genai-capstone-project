from capstone.modules.cve_intelligence.agent_contracts import AGENT_CONTRACTS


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


def test_every_agent_has_a_name_and_purpose():
    for contract in AGENT_CONTRACTS.values():
        assert contract.name
        assert contract.purpose
