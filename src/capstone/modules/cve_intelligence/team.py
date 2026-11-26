"""Riya's CVE team, from her `configs/cve-intelligence.toml`, now in code.

Her contracts (`agent_contracts.py`) and prompts (`prompts/cve/*.txt`) are used unchanged:
- The contract `purpose` is the agent description that the planner and supervisor see.
- `{role}` is the contract name, and `{task}` is her task text below.
- Her prompts end with an "OUTPUT REQUIREMENTS" section for Kavan's AgentTurn schema. This
  engine gives each agent a typed output (Report, Result, or Critique), so that section is
  replaced with `OUTPUT`.

Graph roles: proposer and the four specialists are the team's agents. Her decider is the
supervisor (`team` graph) or the decider (`pipeline` graph), and her critic is the `critique` node.

Her TOML graph was plan -> retrieve -> proposer -> the four specialists -> critic -> decider
(revise: back to retrieve) -> policy -> guardrails -> human -> action. The `pipeline` graph in
`configs/cve.json` is that graph: `fixed.tools` is her retrieve node, and `pipeline.stages` is
proposer, then the four specialists at the same time. One difference: the decider answers
before the critic, and an objection sends the work back to retrieve.

Tools: her TOML named placeholder tools (`knowledge.search`, `records.query`, `policy.check`).
These are the matching read tools of Mrunal's MCP servers (cve, inventory, websearch, rag).
`fetch_reference` saves the page as passages, but `cve.json` lists it as a read tool: it
writes only to the knowledge cache, and only for the allowed vendor sites."""

from pathlib import Path

from capstone.modules.cve_intelligence.agent_contracts import AGENT_CONTRACTS
from capstone.team import PROMPTS, Agent, Team

HERE = Path(__file__).resolve().parent
PROMPT_DIR = next(
    (p for p in (HERE / "prompts", HERE.parents[3] / "prompts" / "cve") if p.is_dir()),
    HERE / "prompts",
)
"""Her `prompts/cve` folder. A wheel install has a copy inside this package (pyproject.toml)."""

TASKS = {
    "proposer": "Analyze the CVE assessment and propose evidence-backed remediation options. Consider vulnerability severity, affected assets, exploitability, business impact, and operational constraints.",  # noqa: E501
    "threat_intel": "Assess vulnerability intelligence including CVSS, EPSS, CISA KEV status, known exploitation, proof-of-concept availability, and threat urgency.",  # noqa: E501
    "infra_sre": "Assess affected infrastructure, installed versions, exposure paths, internet accessibility, patch feasibility, service availability, rollout, and rollback risks.",  # noqa: E501
    "business_owner": "Assess business criticality, affected services, asset ownership, business deadlines, operational disruption, and remediation priorities.",  # noqa: E501
    "compliance": "Assess applicable compliance obligations, mandatory remediation deadlines, audit requirements, and regulatory exposure using available evidence.",  # noqa: E501
    "critic": "Independently challenge the proposal and specialist findings. Identify unsupported assumptions, false positives, inflated severity, missing evidence, and unsafe remediation plans.",  # noqa: E501
    "decider": "Evaluate remediation options, resolve specialist disagreements and critic objections, rank all options, and produce an evidence-backed final recommendation or request bounded revision.",  # noqa: E501
}

KNOWLEDGE = ("search_knowledge", "get_passage")
VENDOR = ("get_vendor_references", "list_fetchable_references", "fetch_reference", "web_search")
"""Vendor pages: known links, a fetch that caches the page as passages, and a web search."""
TOOLS = {
    "proposer": (
        *KNOWLEDGE,
        *VENDOR,
        "get_cve",
        "get_fixed_versions",
        "get_mitigations",
        "find_exposures",
    ),
    "threat_intel": (
        *KNOWLEDGE,
        *VENDOR,
        "get_cve",
        "list_advisories",
        "get_exploits",
        "get_epss_history",
        "get_attack_mapping",
    ),
    "infra_sre": (
        *KNOWLEDGE,
        "find_exposures",
        "get_asset",
        "get_asset_software",
        "get_dependencies",
        "get_fixed_versions",
        "check_change_constraints",
        "next_maintenance_window",
    ),
    "business_owner": (*KNOWLEDGE, "get_asset", "get_cve_impact", "list_risks", "get_product"),
    "compliance": (*KNOWLEDGE, "check_policy", "compute_due_date", "eol_status"),
}

OUTPUT = """OUTPUT
Return only the fields of the output schema. Cite each finding with the passage ID that a tool
returned and an exact, short quote from that passage. If the schema has gaps, put missing
evidence there. Do not invent citations."""


def prompt(name: str) -> str:
    text = (PROMPT_DIR / f"{name}.txt").read_text("utf-8")
    text = text.replace("{role}", AGENT_CONTRACTS[name].name).replace("{task}", TASKS[name])
    return text.split("OUTPUT REQUIREMENTS")[0].rstrip() + "\n\n" + OUTPUT


TEAM = Team(
    agents={
        name: Agent(AGENT_CONTRACTS[name].purpose, prompt(name), tools)
        for name, tools in TOOLS.items()
    },
    prompts={
        **PROMPTS,
        "supervisor": PROMPTS["supervisor"] + "\n\n" + prompt("decider"),
        "pipeline": PROMPTS["pipeline"] + "\n\n" + prompt("decider"),
        "critic": prompt("critic"),
    },
)
