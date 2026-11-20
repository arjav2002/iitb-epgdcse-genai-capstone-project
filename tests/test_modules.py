import pytest
from conftest import make_case
from fastapi.testclient import TestClient

from capstone.api import create_app


def test_existing_http_contract_is_preserved(settings):
    app = create_app(settings, memory=True)
    routes = {
        (method.upper(), path)
        for path, operations in app.openapi()["paths"].items()
        for method in operations
    }

    assert routes == {
        ("GET", "/health"),
        ("GET", "/metrics"),
        ("GET", "/api/config"),
        ("GET", "/api/tools"),
        ("POST", "/api/cases"),
        ("GET", "/api/cases"),
        ("GET", "/api/cases/{case_id}"),
        ("POST", "/api/cases/{case_id}/run"),
        ("POST", "/api/cases/{case_id}/resume"),
        ("POST", "/api/cases/{case_id}/review"),
        ("GET", "/api/cases/{case_id}/events"),
        ("GET", "/api/cases/{case_id}/export"),
        ("GET", "/api/passages"),
        ("POST", "/api/ingest"),
        ("POST", "/api/cases/{case_id}/evidence"),
        ("GET", "/api/memory"),
        ("DELETE", "/api/memory/{key}"),
        ("POST", "/api/lessons"),
        ("POST", "/api/lessons/{key}/review"),
    }


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/cases"),
        ("GET", "/api/cases/missing"),
        ("POST", "/api/cases/missing/run"),
        ("POST", "/api/cases/missing/resume"),
        ("GET", "/api/cases/missing/events"),
        ("GET", "/api/cases/missing/export"),
        ("GET", "/api/passages"),
        ("POST", "/api/ingest"),
        ("POST", "/api/cases/{case_id}/evidence"),
        ("GET", "/api/memory"),
        ("DELETE", "/api/memory/missing"),
        ("POST", "/api/lessons"),
        ("POST", "/api/lessons/missing/review"),
    ],
)
def test_feature_routes_keep_authentication(settings, method, path):
    with TestClient(create_app(settings, memory=True)) as client:
        assert client.request(method, path, json={}).status_code in {401, 403}


def test_knowledge_and_memory_routes_keep_existing_behavior(settings, tmp_path):
    settings.files.roots = {"notes": str(tmp_path)}
    text = "This is synthetic evidence for a module wiring test. " * 40
    (tmp_path / "note.txt").write_text(text, encoding="utf-8")
    headers = {"Authorization": "Bearer test-api-token"}

    with TestClient(create_app(settings, memory=True)) as client:
        ingested = client.post(
            "/api/ingest",
            json={"root_id": "notes", "path": "note.txt"},
            headers=headers,
        )
        assert ingested.status_code == 200
        assert ingested.json()["passages"] == 2
        passages = client.get("/api/passages", headers=headers).json()
        assert "".join(passage["text"] for passage in passages) == text
        assert all(passage["tenant_id"] == "local" for passage in passages)

        created = client.post(
            "/api/cases", json=make_case().request.model_dump(mode="json"), headers=headers
        ).json()
        proposed = client.post(
            "/api/lessons",
            json={
                "text": "Use only reviewed evidence in this wiring test.",
                "conditions": {"scope": "wiring"},
                "source_case": created["id"],
            },
            headers=headers,
        )
        assert proposed.status_code == 200
        key = proposed.json()["id"]
        assert client.get("/api/memory", headers=headers).json() == []
        reviewed = client.post(
            f"/api/lessons/{key}/review",
            json={"approve": True, "reason": "Reviewed wiring-test lesson."},
            headers=headers,
        )
        assert reviewed.json() == {"id": key, "approved": True}
        memories = client.get("/api/memory", headers=headers).json()
        assert len(memories) == 1
        assert memories[0]["id"] == key
        assert memories[0]["conditions"] == {"scope": "wiring"}
        deleted = client.delete(f"/api/memory/{key}", headers=headers)
        assert deleted.json() == {"deleted": key, "audit_retained": True}
        assert client.get("/api/memory", headers=headers).json() == []
        assert client.delete(f"/api/memory/{key}", headers=headers).status_code == 404


def test_memory_routes_keep_disabled_feature_guard(settings):
    settings.features.memory = False
    headers = {"Authorization": "Bearer test-api-token"}

    with TestClient(create_app(settings, memory=True)) as client:
        response = client.get("/api/memory", headers=headers)

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "MEMORY_DISABLED"
