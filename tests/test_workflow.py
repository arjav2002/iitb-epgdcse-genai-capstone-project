import pytest
from conftest import ROOT

from capstone import workflow
from capstone.modules.cve_intelligence import workflow as cve_workflows
from capstone.modules.cve_intelligence.agent_contracts import AGENT_CONTRACTS
from capstone.modules.cve_intelligence.workflow import BRIEF
from capstone.settings import load_settings
from capstone.workflows import FixedPath, SingleAgent, Supervisor


class EMPTY(SingleAgent):
    pass


class TYPO(SingleAgent):
    AGENTS = {"a": workflow.Agent("d", "p")}
    PROMPTS = {"critc": "A typing error."}


class ONLY(SingleAgent):
    AGENTS = {"a": workflow.Agent("d", "p")}


class NO_GRAPH(workflow.Workflow):
    AGENTS = {"a": workflow.Agent("d", "p")}


def test_the_configs_name_workflows_that_load():
    for path in [*(ROOT / "configs").glob("*.json"), *(ROOT / "evals").glob("*/*/config.json")]:
        workflow.load(load_settings(path).workflow)


def test_a_workflow_needs_agents_known_prompts_and_a_graph():
    with pytest.raises(ValueError, match="no AGENTS"):
        workflow.load("test_workflow:EMPTY")
    with pytest.raises(ValueError, match="unknown nodes"):
        workflow.load("test_workflow:TYPO")
    with pytest.raises(ValueError, match="no graph"):
        workflow.load("test_workflow:NO_GRAPH")
    with pytest.raises(ValueError, match="module:Class"):
        workflow.load("capstone.workflows.research")


def test_a_workflow_with_only_agents_gets_the_default_prompts():
    assert workflow.load("test_workflow:ONLY").prompts == workflow.DEFAULT_PROMPTS


def test_the_three_cve_workflows_share_the_agents_and_prompts():
    shapes = {"CveFixedPath": FixedPath, "CveSingleAgent": SingleAgent, "CveSupervisor": Supervisor}
    loaded = []
    for name, shape in shapes.items():
        found = workflow.load(f"capstone.modules.cve_intelligence.workflow:{name}")
        assert isinstance(found, shape) and isinstance(found, cve_workflows.CveTriage)
        loaded.append(found)
    first, *rest = loaded
    for other in rest:  # so E1 compares only the graph shape
        assert other.agents == first.agents
        assert other.prompts == first.prompts and other.skills == first.skills


def test_riyas_cve_workflow_uses_her_contracts_and_prompts():
    cve = workflow.load("capstone.modules.cve_intelligence.workflow:CveSupervisor")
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
