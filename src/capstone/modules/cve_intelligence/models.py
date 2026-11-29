from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class CVEIntelligence(BaseModel):
    """Core vulnerability intelligence."""

    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    description: str
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    epss_score: float | None = Field(default=None, ge=0, le=1)
    in_kev: bool = False
    published_date: datetime | None = None
    references: list[str] = Field(default_factory=list)


class EvidenceItem(BaseModel):
    """Evidence supporting or contradicting an exposure assessment."""

    source: str
    summary: str
    observed_at: datetime | None = None
    supports_exposure: bool | None = None


class AssetExposure(BaseModel):
    """Assessment of a vulnerability against an inventoried asset."""

    asset_id: str
    product_name: str
    installed_version: str | None = None
    affected_version_range: str | None = None

    exposure_status: Literal[
        "confirmed",
        "potential",
        "not_exposed",
        "unknown",
    ] = "unknown"

    internet_facing: bool | None = None
    attack_path: str | None = None
    evidence: list[EvidenceItem] = Field(default_factory=list)


class BusinessImpact(BaseModel):
    """Business context associated with an affected asset."""

    service_name: str
    business_criticality: Literal[
        "critical",
        "high",
        "medium",
        "low",
        "unknown",
    ] = "unknown"

    owner: str | None = None
    remediation_deadline: datetime | None = None
    change_approval_required: bool = False
    minimum_healthy_replicas: int | None = Field(default=None, ge=0)


class RemediationOption(BaseModel):
    """A possible action for reducing vulnerability risk."""

    action: str
    description: str
    estimated_duration: str | None = None
    expected_disruption: str | None = None
    residual_risk: str | None = None
    requires_approval: bool = True


class CVEAssessment(BaseModel):
    """Consolidated input and assessment for a CVE case."""

    case_id: str
    cve: CVEIntelligence
    affected_assets: list[AssetExposure] = Field(default_factory=list)
    business_impacts: list[BusinessImpact] = Field(default_factory=list)
    remediation_options: list[RemediationOption] = Field(default_factory=list)
