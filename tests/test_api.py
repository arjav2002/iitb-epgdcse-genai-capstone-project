import json

import pytest
from conftest import ACTION, PLAN, result
from fastapi.testclient import TestClient

from capstone.api import create_app
from capstone.runtime import open_engine

AUTH = {"Authorization": "Bearer test-token"}


@pytest.fixture
def client(settings, scripted, local_tools, monkeypatch):
    monkeypatch.setenv("CAPSTONE_API_TOKEN", "test-token")
    models = scripted(Plan=[PLAN], Result=[result(action=ACTION)])
    config = settings(graph="single", features={"critic": False})
    app = create_app(lambda: open_engine(config, models, local_tools[0]))
    with TestClient(app) as client:
        yield client, local_tools[1]


def events(body: str) -> list[tuple[str, dict]]:
    found, name = [], None
    for line in body.splitlines():
        if line.startswith("event:"):
            name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            found.append((name, json.loads(line.split(":", 1)[1])))
    return found


def test_health_and_metrics_are_open(client):
    http, _ = client
    assert http.get("/health").json() == {"status": "ok"}
    assert "capstone_runs_total" in http.get("/metrics/").text


def test_protected_routes_need_the_token(client):
    http, _ = client
    assert http.post("/runs", json={"request": "x"}).status_code == 401
    bad = {"Authorization": "Bearer wrong"}
    assert http.post("/runs", json={"request": "x"}, headers=bad).status_code == 401


def test_no_token_configured_fails_closed(client, monkeypatch):
    http, _ = client
    monkeypatch.delenv("CAPSTONE_API_TOKEN")
    assert http.post("/runs", json={"request": "x"}, headers=AUTH).status_code == 401


def test_stream_then_review_then_write(client):
    http, written = client
    response = http.post("/runs", json={"request": "Record it.", "thread_id": "a1"}, headers=AUTH)
    stream = events(response.text)
    assert stream[0] == ("thread", {"thread_id": "a1"})
    assert ("update", "plan") in [(n, next(iter(d))) for n, d in stream if n == "update"]
    final = stream[-1][1]
    assert final["status"] == "awaiting_review"
    sha = final["review"][0]["payload_sha256"]

    decision = {"decision": "approve", "payload_sha256": sha, "reviewer": "lead"}
    done = http.post("/runs/a1/review", json=decision, headers=AUTH).json()
    assert done["status"] == "done" and written[0]["approval"] == sha
    assert http.post("/runs/a1/review", json=decision, headers=AUTH).status_code == 409


def test_unknown_thread_is_404(client):
    http, _ = client
    assert http.get("/runs/nope", headers=AUTH).status_code == 404
