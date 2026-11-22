import pytest
from fastapi.testclient import TestClient
from langgraph.store.memory import InMemoryStore
from langgraph_sdk import Auth

from capstone import memory
from capstone.api import app, store
from capstone.auth import authenticate


@pytest.fixture
def client():
    memory_store = InMemoryStore()
    app.dependency_overrides[store] = lambda: memory_store
    with TestClient(app) as http:
        yield http, memory_store
    app.dependency_overrides.clear()


async def test_token_is_checked(monkeypatch):
    monkeypatch.setenv("CAPSTONE_API_TOKEN", "test-token")
    assert (await authenticate("Bearer test-token"))["identity"] == "operator"
    for header in (None, "", "Bearer wrong", "Basic test-token", "Bearer t\u00e9st"):
        with pytest.raises(Auth.exceptions.HTTPException):
            await authenticate(header)


async def test_no_token_configured_fails_closed(monkeypatch):
    monkeypatch.delenv("CAPSTONE_API_TOKEN", raising=False)
    with pytest.raises(Auth.exceptions.HTTPException):
        await authenticate("Bearer anything")


async def test_edit_review_freeze_and_delete_memory(client):
    http, memory_store = client
    prompt = {"agent": "critic", "prompt": "Check the sources."}
    key = await memory.propose(memory_store, "procedural", prompt, source="dev-1")
    pending = http.get("/memory/procedural", params={"status": "pending"}).json()
    assert pending[key]["content"] == prompt

    edited = {"agent": "critic", "prompt": "Check every source."}
    body = {"content": edited, "editor": "lead"}
    assert http.put(f"/memory/procedural/{key}", json=body).json()["content"] == edited
    bad = {"content": {"agent": "critic"}, "editor": "lead"}
    assert http.put(f"/memory/procedural/{key}", json=bad).status_code == 422
    assert http.put(f"/memory/profile/{key}", json=body).status_code == 422

    review = {"approve": True, "reviewer": "lead", "reason": "Helps."}
    assert http.post(f"/memory/procedural/{key}/review", json=review).json()["status"] == "approved"
    assert http.post(f"/memory/procedural/{key}/review", json=review).status_code == 409
    assert http.put(f"/memory/procedural/{key}", json=body).status_code == 409
    assert http.post("/memory/procedural/nope/review", json=review).status_code == 404

    counts = {"semantic": 0, "episodic": 0, "procedural": 1}
    assert http.post("/playbooks/v1/freeze").json() == {"playbook": "v1", "items": counts}
    assert http.post("/playbooks/v1/freeze").status_code == 409

    assert http.delete(f"/memory/procedural/{key}").json() == {"deleted": key}
    assert http.get("/memory/procedural").json() == {}


def test_metrics_count_log_events_and_need_no_secret_labels(client):
    from capstone import inference, logs, metrics

    metrics.enable()
    inference.record("chat", "m1", caller="work|model", input_tokens=10, output_tokens=4, cost=0.5)
    logs.get_logger("t").warning("guardrail_block", thread_id="t1", stage="input", findings=["x"])
    logs.get_logger("t").info("run_end", thread_id="t1", status="done", error=None, seconds=1.5)
    http, _ = client
    body = http.get("/metrics").text
    assert (
        'capstone_model_tokens_total{caller="work|model",direction="input",kind="chat",model="m1"}'
        in body
    )
    assert 'capstone_blocks_total{stage="guardrail_input"}' in body
    assert 'capstone_runs_total{status="done"}' in body
    assert "t1" not in body
