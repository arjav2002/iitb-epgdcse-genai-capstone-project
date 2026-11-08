import os
from uuid import uuid4

from fastapi.testclient import TestClient

from cve_response.core.config import Settings
from cve_response.main import create_app


def test_case_round_trip_with_postgres() -> None:
    settings = Settings(database_url=os.environ["CVE_TEST_DATABASE_URL"])
    payload = {
        "cve_id": "CVE-2099-0001",
        "assets": [{"name": "finance-api", "product": "example-logging-core", "version": "1.0.0"}],
        "deployment_facts": {"replicas": 3, "outbound_access": False},
        "operational_constraints": {"minimum_healthy_replicas": 2},
    }

    with TestClient(create_app(settings)) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        assert client.get("/readyz").json() == {"status": "ready"}
        created = client.post("/api/v1/cases", json=payload)
        assert created.status_code == 201
        case = created.json()
        fetched = client.get(f"/api/v1/cases/{case['id']}")
        missing = client.get(f"/api/v1/cases/{uuid4()}")
        invalid = client.post("/api/v1/cases", json={**payload, "assets": []})

    assert fetched.status_code == 200
    assert fetched.json()["assets"][0]["version"] == "1.0.0"
    assert fetched.json()["id"] == case["id"]
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "CASE_NOT_FOUND"
    assert invalid.status_code == 422
