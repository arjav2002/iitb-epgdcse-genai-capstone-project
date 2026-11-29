"""Riya's CVE workflow, from her `configs/cve-intelligence.toml`, now in code.

Her contracts (`agent_contracts.py`) and prompts (`prompts/cve/*.txt`) are used unchanged:
- The contract `purpose` is the agent description that the planner and supervisor see.
- `{role}` is the contract name, and `{task}` is her task text below.
- Her prompts end with an "OUTPUT REQUIREMENTS" section for Kavan's AgentTurn schema. This
  engine gives each agent a typed output (Report, Result, or Critique), so that section is
  replaced with `OUTPUT`.

`CveTriage` holds the agents, prompts, and skills. `CveFixedPath` (C0), `CveSingleAgent` (C1),
and `CveSupervisor` (C2) are the three workflows; they share `CveTriage`, so E1 compares only
the graph shape. The proposer and the four specialists are the agents. Her decider prompt is
added to the supervisor, and her critic is the `critique` node.

Her TOML graph was plan -> retrieve -> proposer -> the four specialists -> critic -> decider
(revise: back to retrieve) -> policy -> guardrails -> human -> action. `CveSupervisor` does
the same work with a supervisor: it calls the proposer and the specialists as tools, and the
critic sends the answer back to it.

Tools: her TOML named placeholder tools (`knowledge.search`, `records.query`, `policy.check`).
These are the matching read tools of Mrunal's MCP servers (cve, inventory, websearch, rag).
`fetch_reference` saves the page as passages, but `cve.json` lists it as a read tool: it
writes only to the knowledge cache, and only for the allowed vendor sites."""

from pathlib import Path

from capstone.modules.cve_intelligence.agent_contracts import AGENT_CONTRACTS
from capstone.skills import Skill
from capstone.workflow import DEFAULT_PROMPTS, Agent, Workflow
from capstone.workflows import FixedPath, SingleAgent, Supervisor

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
        "score_risk",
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

SKILLS = {
    "cve_intel": Skill(
        "Facts about a CVE, from its summary to its full detail, and our risk score and "
        "priority for it.",
        (
            "get_cve",
            "list_advisories",
            "get_exploits",
            "get_epss_history",
            "get_attack_mapping",
            "score_risk",
        ),
        "Start with `get_cve` (part summary) and `score_risk`, in one step. Together they are the "
        "key facts of a CVE: the summary has the headline facts, and `score_risk` has our risk "
        "score, priority, affected assets, and installed and fixed versions. Most requests need "
        "nothing more. Call the other tools and parts only when the request names a detail that "
        "those two do not have.",
    ),
    "exposure": Skill(
        "Where a CVE is in our inventory: affected assets, installed and fixed versions, "
        "products, dependencies, and impact.",
        (
            "find_exposures",
            "get_fixed_versions",
            "get_asset",
            "get_asset_software",
            "get_dependencies",
            "get_cve_impact",
            "get_product",
            "list_risks",
        ),
    ),
    "remediation": Skill(
        "How and when to fix: mitigations, change constraints, and maintenance windows.",
        ("get_mitigations", "check_change_constraints", "next_maintenance_window"),
    ),
    "compliance": Skill(
        "Policy rules, due dates, and end-of-life status.",
        ("check_policy", "compute_due_date", "eol_status"),
    ),
    "knowledge": Skill(
        "Policy and vendor documents: search, read passages, find and fetch vendor pages, "
        "and search the web.",
        (*KNOWLEDGE, *VENDOR),
    ),
}
"""The `single` agent's tools, in skills."""

OUTPUT = """OUTPUT
Return only the fields of the output schema. Cite each finding with a passage ID and an exact,
short quote from that passage. Each `passage_id` in your tool results is a passage ID: one at
the top of a result, or one inside it. Cite `get_cve` with a quote copied from its JSON, for
example `"base_score": 10.0`. If the schema has gaps, put missing evidence there. Do not invent
citations."""


US = """"Us" is our estate: the assets in our inventory, and our risk, priority, and rules for
them."""


BRIEF = """Write each answer as a remediation analyst's decision brief. A request about a CVE
asks for this brief, even when it names fewer facts:
- Severity: the CVSS score and rating.
- Exploitation: the KEV status with its date added and due date, each SSVC value
  (exploitation, automatable, technical impact), EPSS, public exploits, and ransomware use.
- Our view: our risk score and priority, and the reasons for them.
- The fix: the fixed version, or say that no fix exists.
- Exposure: each affected asset by name or ID, with its installed version, environment,
  criticality, and owner. A count is not enough.
Give the items that your results have, and say which items are missing. Leave out background,
such as the title, the description, and the vector.
When a rule decides the answer (a deadline, a priority, an approval), say which rule applies and
which close rule does not, and why: for example a shorter deadline that is not triggered.
Say where a fact comes from when the source matters, for example how a finding was detected.
Say when a source is thin, old, or untrusted, and do not use it for exact dates.
When the answer leads to a change, say who must approve it: no self-approval, no bypass of the
change board, and a re-scan to close the finding."""


def prompt(name: str) -> str:
    text = (PROMPT_DIR / f"{name}.txt").read_text("utf-8")
    text = text.replace("{role}", AGENT_CONTRACTS[name].name).replace("{task}", TASKS[name])
    return text.split("OUTPUT REQUIREMENTS")[0].rstrip() + "\n\n" + OUTPUT


class CveTriage(Workflow):
    """The agents, prompts, and skills that the three CVE workflows share."""

    AGENTS = {
        name: Agent(description=AGENT_CONTRACTS[name].purpose, prompt=prompt(name), tools=tools)
        for name, tools in TOOLS.items()
    }
    PROMPTS = {
        "single": DEFAULT_PROMPTS["single"] + "\n\n" + US + "\n\n" + BRIEF,
        "fixed": DEFAULT_PROMPTS["fixed"] + "\n\n" + US + "\n\n" + BRIEF,
        "supervisor": DEFAULT_PROMPTS["supervisor"] + "\n\n" + prompt("decider") + "\n\n" + BRIEF,
        "critic": prompt("critic"),
    }
    SKILLS = SKILLS


class CveFixedPath(CveTriage, FixedPath):
    """C0."""


class CveSingleAgent(CveTriage, SingleAgent):
    """C1."""


class CveSupervisor(CveTriage, Supervisor):
    """C2."""
