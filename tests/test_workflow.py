import pytest
from conftest import ROOT

from capstone import workflow
from capstone.modules.cve_intelligence.agent_contracts import AGENT_CONTRACTS
from capstone.modules.cve_intelligence.agents import BRIEF
from capstone.settings import load_settings
from capstone.workflows import FixedPath, SingleAgent, Supervisor


class EMPTY(SingleAgent):
    AGENTS = {}


class NO_GRAPH(workflow.Workflow):
    pass


def test_the_configs_name_workflows_that_load():
    for path in [*(ROOT / "configs").glob("*.json"), *(ROOT / "evals").glob("*/*/config.json")]:
        workflow.load(load_settings(path).workflow)


def test_a_workflow_needs_agents_and_a_graph():
    with pytest.raises(ValueError, match="no AGENTS"):
        workflow.load("test_workflow:EMPTY")
    with pytest.raises(ValueError, match="no graph"):
        workflow.load("test_workflow:NO_GRAPH")
    with pytest.raises(ValueError, match="module:Class"):
        workflow.load("capstone.workflows")


def test_the_three_workflows_share_the_agents_and_prompts():
    loaded = [
        workflow.load(f"capstone.workflows:{c.__name__}")
        for c in (FixedPath, SingleAgent, Supervisor)
    ]
    first, *rest = loaded
    for other in rest:  # so E1 compares only the graph shape
        assert other.agents == first.agents
        assert other.prompts == first.prompts and other.skills == first.skills


def test_riyas_cve_agents_use_her_contracts_and_prompts():
    cve = workflow.load("capstone.workflows:Supervisor")
    assert set(cve.agents) == {
        "proposer",
        "threat_intel",
        "infra_sre",
        "business_owner",
        "compliance",
    }
    for name, agent in cve.agents.items():
        assert agent.description == AGENT_CONTRACTS[name].purpose
        assert agent.tools and "search_knowledge" in agent.tools
    prompts = [a.prompt for a in cve.agents.values()] + [
        cve.prompts["supervisor"],
        cve.prompts["critic"],
    ]
    for text in prompts:
        assert "{role}" not in text and "{task}" not in text
        assert "OUTPUT REQUIREMENTS" not in text and "AgentTurn" not in text
    assert AGENT_CONTRACTS["decider"].name in cve.prompts["supervisor"]
    for step in ("single", "fixed", "supervisor"):  # every shape's answer, so E1 is fair
        assert cve.prompts[step].endswith(BRIEF)
