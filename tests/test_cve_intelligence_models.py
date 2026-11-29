import pytest
from pydantic import ValidationError

from capstone.modules.cve_intelligence.models import (
    CVEAssessment,
    CVEIntelligence,
)


def test_valid_cve_intelligence():
    cve = CVEIntelligence(
        cve_id="CVE-2021-44228",
        description="Log4Shell vulnerability",
        cvss_score=10.0,
        epss_score=0.97,
        in_kev=True,
    )

    assert cve.cve_id == "CVE-2021-44228"
    assert cve.in_kev is True


def test_invalid_cve_id():
    with pytest.raises(ValidationError):
        CVEIntelligence(
            cve_id="INVALID-CVE",
            description="Invalid CVE",
        )


def test_cve_assessment_creation():
    cve = CVEIntelligence(
        cve_id="CVE-2021-44228",
        description="Log4Shell vulnerability",
    )

    assessment = CVEAssessment(
        case_id="CASE-001",
        cve=cve,
    )

    assert assessment.case_id == "CASE-001"
    assert assessment.affected_assets == []
    assert assessment.remediation_options == []
