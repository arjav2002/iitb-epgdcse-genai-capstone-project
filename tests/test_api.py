import pytest
from fastapi.testclient import TestClient
from langgraph.store.memory import InMemoryStore
from langgraph_sdk import Auth

from capstone import memory
from capstone.api import app, store
from capstone.auth import authenticate
from capstone.schemas import Lesson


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


async def test_review_freeze_and_delete_lessons(client):
    http, memory_store = client
    lesson = Lesson(text="Cite sources.", applies_when=["cite"])
    key = await memory.propose(memory_store, lesson, source="dev-1")
    assert http.get("/lessons", params={"status": "pending"}).json()[key]["text"] == "Cite sources."

    review = {"approve": True, "reviewer": "lead", "reason": "Helps."}
    assert http.post(f"/lessons/{key}/review", json=review).json()["status"] == "approved"
    assert http.post("/lessons/nope/review", json=review).status_code == 404

    assert http.post("/playbooks/v1/freeze").json() == {"playbook": "v1", "lessons": 1}
    assert http.post("/playbooks/v1/freeze").status_code == 409

    assert http.delete(f"/lessons/{key}").json() == {"deleted": key}
    assert http.get("/lessons").json() == {}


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
