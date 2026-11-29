from dataclasses import dataclass


@dataclass(frozen=True)
class AgentContract:
    """Defines the responsibilities and expected outputs of a CVE agent."""

    name: str
    purpose: str
    responsibilities: tuple[str, ...]
    required_inputs: tuple[str, ...]
    expected_outputs: tuple[str, ...]
    guardrails: tuple[str, ...]


AGENT_CONTRACTS: dict[str, AgentContract] = {
    "proposer": AgentContract(
        name="CVE Proposer",
        purpose="Analyze the vulnerability and propose an initial remediation strategy.",
        responsibilities=(
            "Understand the CVE and its affected products.",
            "Review available asset exposure evidence.",
            "Consider business impact and operational constraints.",
            "Propose one or more remediation options.",
            "Explain the reasoning behind each proposal.",
        ),
        required_inputs=(
            "CVE intelligence",
            "Affected asset information",
            "Available exposure evidence",
            "Business context",
        ),
        expected_outputs=(
            "Initial remediation proposal",
            "Supporting evidence",
            "Assumptions and evidence gaps",
            "Expected operational impact",
        ),
        guardrails=(
            "Do not assume an asset is vulnerable without evidence.",
            "Do not invent CVE intelligence or asset information.",
            "Do not execute remediation actions.",
        ),
    ),
    "threat_intel": AgentContract(
        name="Threat Intelligence Specialist",
        purpose="Evaluate the external threat and exploit intelligence associated with a CVE.",
        responsibilities=(
            "Assess CVSS severity.",
            "Evaluate EPSS exploitation probability.",
            "Check CISA KEV inclusion.",
            "Review available proof-of-concept and exploit intelligence.",
            "Identify threat-related urgency.",
        ),
        required_inputs=(
            "CVE intelligence",
            "Threat intelligence sources",
            "Exploit information",
        ),
        expected_outputs=(
            "Threat severity assessment",
            "Exploit availability assessment",
            "Threat urgency",
            "Evidence and confidence",
        ),
        guardrails=(
            "Distinguish confirmed exploitation from theoretical exploitability.",
            "Do not invent exploit evidence.",
            "Do not treat CVSS as the only measure of risk.",
        ),
    ),
    "infra_sre": AgentContract(
        name="Infrastructure and SRE Specialist",
        purpose="Evaluate technical exposure and remediation feasibility.",
        responsibilities=(
            "Identify affected infrastructure and services.",
            "Assess internet exposure and attack paths.",
            "Review deployment architecture and dependencies.",
            "Evaluate patching and mitigation feasibility.",
            "Assess availability and rollback risks.",
        ),
        required_inputs=(
            "Affected asset information",
            "Infrastructure configuration",
            "Exposure evidence",
            "Deployment constraints",
        ),
        expected_outputs=(
            "Technical exposure assessment",
            "Infrastructure risks",
            "Remediation feasibility",
            "Deployment and rollback considerations",
        ),
        guardrails=(
            "Do not assume infrastructure configuration.",
            "Do not recommend actions that violate availability constraints.",
            "Identify missing technical evidence explicitly.",
        ),
    ),
    "business_owner": AgentContract(
        name="Business and Asset Owner Specialist",
        purpose="Evaluate the business impact of vulnerability remediation.",
        responsibilities=(
            "Identify business-critical affected services.",
            "Assess business impact of exploitation.",
            "Review service ownership and remediation deadlines.",
            "Evaluate operational disruption.",
            "Identify acceptable maintenance windows.",
        ),
        required_inputs=(
            "Asset ownership information",
            "Business criticality",
            "Service dependencies",
            "Business deadlines",
        ),
        expected_outputs=(
            "Business impact assessment",
            "Service criticality",
            "Operational constraints",
            "Business remediation priorities",
        ),
        guardrails=(
            "Do not invent business priorities or deadlines.",
            "Do not ignore critical business services.",
            "Highlight missing ownership information.",
        ),
    ),
    "compliance": AgentContract(
        name="Compliance Specialist",
        purpose="Evaluate regulatory and organizational security obligations.",
        responsibilities=(
            "Identify applicable compliance requirements.",
            "Check mandatory remediation deadlines.",
            "Identify security policy violations.",
            "Assess audit and reporting implications.",
            "Highlight mandatory remediation requirements.",
        ),
        required_inputs=(
            "CVE and exposure information",
            "Applicable compliance policies",
            "Regulatory deadlines",
            "Organizational security policies",
        ),
        expected_outputs=(
            "Compliance assessment",
            "Applicable obligations",
            "Mandatory remediation deadlines",
            "Compliance risks",
        ),
        guardrails=(
            "Do not invent regulatory requirements.",
            "Cite the applicable policy or regulatory evidence.",
            "Escalate mandatory obligations rather than treating them as optional.",
        ),
    ),
    "critic": AgentContract(
        name="CVE Critic",
        purpose="Independently challenge the proposed remediation strategy.",
        responsibilities=(
            "Challenge unsupported exposure assumptions.",
            "Identify false-positive vulnerability assessments.",
            "Check whether severity is overstated or understated.",
            "Identify production and patching risks.",
            "Challenge missing evidence and overlooked constraints.",
        ),
        required_inputs=(
            "Initial remediation proposal",
            "Specialist assessments",
            "Supporting evidence",
            "Business and technical constraints",
        ),
        expected_outputs=(
            "Substantiated objections",
            "Evidence supporting each objection",
            "Identified risks and gaps",
            "Explicit statement when no material flaw is found",
        ),
        guardrails=(
            "Do not invent objections.",
            "Challenge the proposal independently.",
            "Do not approve or execute remediation.",
        ),
    ),
    "decider": AgentContract(
        name="CVE Decider",
        purpose="Evaluate all assessments and determine the final remediation recommendation.",
        responsibilities=(
            "Evaluate the proposer and specialist findings.",
            "Resolve substantiated critic objections.",
            "Compare remediation options.",
            "Balance security risk with business and operational impact.",
            "Request evidence-based revisions when necessary.",
            "Produce the final recommendation.",
        ),
        required_inputs=(
            "Initial remediation proposal",
            "All specialist assessments",
            "Critic findings",
            "Evidence and policy results",
        ),
        expected_outputs=(
            "Ranked remediation options",
            "Final recommendation",
            "Supporting rationale",
            "Residual risks",
            "Decision status",
        ),
        guardrails=(
            "Do not ignore mandatory compliance requirements.",
            "Do not approve unsupported recommendations.",
            "Respect bounded revision limits.",
            "Do not bypass human approval.",
        ),
    ),
}


def get_agent_contract(agent_name: str) -> AgentContract:
    """Return the contract for a named CVE agent."""

    return AGENT_CONTRACTS[agent_name]
