import pytest
from pydantic import ValidationError

from cve_response.modules.cases.schemas.case import CaseCreate


def valid_case() -> dict[str, object]:
    return {
        "cve_id": "CVE-2099-0001",
        "assets": [{"name": "finance-api", "product": "example-logging-core", "version": "1.0.0"}],
        "deployment_facts": {"replicas": 3, "outbound_access": False},
        "operational_constraints": {"minimum_healthy_replicas": 2},
    }


@pytest.mark.parametrize(
    "change",
    [
        {"cve_id": "not-a-cve"},
        {"assets": []},
        {"assets": [{"name": "finance-api", "product": "x", "version": ""}]},
        {"unexpected": True},
        {"deployment_facts": {"replicas": 1_000_001}},
    ],
)
def test_case_rejects_invalid_input(change: dict[str, object]) -> None:
    payload = valid_case() | change

    with pytest.raises(ValidationError):
        CaseCreate.model_validate(payload)


def test_case_accepts_versioned_asset_and_context() -> None:
    payload = valid_case()

    case = CaseCreate.model_validate(payload)

    assert case.assets[0].version == "1.0.0"
    assert case.deployment_facts["outbound_access"] is False
