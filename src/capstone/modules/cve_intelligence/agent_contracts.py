from dataclasses import dataclass


@dataclass(frozen=True)
class AgentContract:
    """The name and purpose of a CVE agent."""

    name: str
    purpose: str


AGENT_CONTRACTS: dict[str, AgentContract] = {
    "proposer": AgentContract(
        name="CVE Proposer",
        purpose="Analyze the vulnerability and propose an initial remediation strategy.",
    ),
    "threat_intel": AgentContract(
        name="Threat Intelligence Specialist",
        purpose="Evaluate the external threat and exploit intelligence associated with a CVE.",
    ),
    "infra_sre": AgentContract(
        name="Infrastructure and SRE Specialist",
        purpose="Evaluate technical exposure and remediation feasibility.",
    ),
    "business_owner": AgentContract(
        name="Business and Asset Owner Specialist",
        purpose="Evaluate the business impact of vulnerability remediation.",
    ),
    "compliance": AgentContract(
        name="Compliance Specialist",
        purpose="Evaluate regulatory and organizational security obligations.",
    ),
    "critic": AgentContract(
        name="CVE Critic",
        purpose="Independently challenge the proposed remediation strategy.",
    ),
    "decider": AgentContract(
        name="CVE Decider",
        purpose="Evaluate all assessments and determine the final remediation recommendation.",
    ),
}
