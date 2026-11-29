import dataclasses

import pytest
from conftest import ROOT

from capstone import workflow
from capstone.modules.cve_intelligence.agent_contracts import AGENT_CONTRACTS
from capstone.modules.cve_intelligence.workflow import BRIEF
from capstone.settings import load_settings


def test_the_configs_name_teams_that_load():
    for name in ("base.json", "cve.json"):
        workflow.load(load_settings(ROOT / "configs" / name).workflow)


def test_a_team_needs_agents_and_every_step_prompt(monkeypatch):
    import conftest

    monkeypatch.setattr(
        conftest, "EMPTY", dataclasses.replace(workflow.WORKFLOW, agents={}), raising=False
    )
    monkeypatch.setattr(
        conftest, "NO_CRITIC", dataclasses.replace(workflow.WORKFLOW, prompts={}), raising=False
    )
    with pytest.raises(ValueError, match="at least one agent"):
        workflow.load("conftest:EMPTY")
    with pytest.raises(ValueError, match="no prompt"):
        workflow.load("conftest:NO_CRITIC")


def test_riyas_cve_team_uses_her_contracts_and_prompts():
    cve = workflow.load("capstone.modules.cve_intelligence.workflow:WORKFLOW")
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
    for step in ("single", "fixed", "supervisor"):  # every graph's answer, so E1 is fair
        assert cve.prompts[step].endswith(BRIEF)


def test_a_workflow_with_only_agents_gets_the_default_prompts(monkeypatch):
    import conftest

    only = workflow.Workflow(agents={"a": workflow.Agent("d", "p")})
    monkeypatch.setattr(conftest, "ONLY", only, raising=False)
    assert workflow.load("conftest:ONLY").prompts == workflow.PROMPTS
