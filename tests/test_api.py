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


async def test_list_freeze_and_forget_memory(client):
    http, memory_store = client
    fact = {"subject": "KEV", "predicate": "is checked before", "object": "EPSS", "context": None}
    args = {"action": "create", "scope": "a", "content": fact}
    key = await memory.write(memory_store, "semantic", args, "test")
    await memory.register(memory_store, "a", "t1")
    assert http.get("/memory/semantic").json() == {}
    listed = http.get("/memory/semantic", params={"tenant": "a"}).json()
    assert listed[key]["content"] == fact
    assert http.get("/memory/procedural").status_code == 422
    assert http.get("/memory/semantic", params={"tenant": "_shared"}).status_code == 422

    counts = {"semantic": 1, "episodic": 0}
    frozen = http.post("/playbooks/v1/freeze", params={"tenant": "a"}).json()
    assert frozen == {"playbook": "v1", "items": counts}
    assert http.post("/playbooks/v1/freeze").status_code == 409

    assert http.post("/threads/t1/forget").json() == {"thread_id": "t1", "items": 0}
    await memory.register(memory_store, "a", "t2")
    gone = http.post("/tenants/a/forget").json()
    assert gone["threads"] == ["t2"] and gone["items"] >= 2
    assert http.get("/memory/semantic", params={"tenant": "a"}).json() == {}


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
