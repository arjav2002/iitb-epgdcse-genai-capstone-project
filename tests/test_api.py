import json
from pathlib import Path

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
    args = {"action": "create", "content": fact}
    key = await memory.write(memory_store, "semantic", args, "test")
    listed = http.get("/memory/semantic").json()
    assert listed[key]["content"] == fact
    assert http.get("/memory/procedural").status_code == 422

    counts = {"semantic": 1, "episodic": 0}
    frozen = http.post("/playbooks/v1/freeze").json()
    assert frozen == {"playbook": "v1", "items": counts}
    assert http.post("/playbooks/v1/freeze").status_code == 409

    session = memory.session_namespace("t1")
    await memory_store.aput(session, "k", memory.value("semantic", fact))
    assert http.post("/threads/t1/forget").json() == {"thread_id": "t1", "items": 1}
    assert list(http.get("/memory/semantic").json()) == [key]


def test_metrics_count_log_events_and_need_no_secret_labels(client):
    from capstone import inference, logs

    inference.record("chat", "m1", input_tokens=10, output_tokens=4, cost=0.5)
    logs.get_logger("t").warning("guardrail_block", thread_id="t1", stage="input", findings=["x"])
    logs.get_logger("t").info("run_end", thread_id="t1", status="done", error=None, seconds=1.5)
    http, _ = client
    body = http.get("/capstone/metrics").text
    assert 'capstone_model_cost_usd_total{kind="chat",model="m1"}' in body
    assert 'capstone_blocks_total{stage="guardrail_input"}' in body
    assert 'capstone_run_seconds_count{status="done"}' in body
    assert "t1" not in body


async def test_only_a_reviewer_answers_a_review_and_the_server_names_the_reviewer(monkeypatch):
    from types import SimpleNamespace

    from capstone.auth import on_run, on_store, on_thread_update

    monkeypatch.setenv("CAPSTONE_API_TOKEN", "op-token")
    monkeypatch.setenv("CAPSTONE_REVIEWER_TOKEN", "rv-token")
    monkeypatch.setenv("CAPSTONE_REVIEWER_NAME", "alice")
    operator = await authenticate("Bearer op-token")
    reviewer = await authenticate("Bearer rv-token")
    assert reviewer["identity"] == "alice"

    def ctx(user, action="create_run"):
        return SimpleNamespace(
            user=SimpleNamespace(identity=user["identity"]),
            permissions=user["permissions"],
            action=action,
        )

    def resume():
        answer = {"decision": "approve", "payload_sha256": "x", "reviewer": "ciso"}
        return {"kwargs": {"command": {"resume": answer}}}

    await on_run(ctx(operator), {"kwargs": {"input": {"request": "Assess."}}})
    with pytest.raises(Auth.exceptions.HTTPException):
        await on_run(ctx(operator), resume())
    with pytest.raises(Auth.exceptions.HTTPException):
        await on_run(ctx(reviewer), {"kwargs": {"input": {"request": "Assess."}}})
    value = resume()
    await on_run(ctx(reviewer), value)
    assert value["kwargs"]["command"]["resume"]["reviewer"] == "alice"

    for user in (operator, reviewer):
        with pytest.raises(Auth.exceptions.HTTPException):
            await on_thread_update(ctx(user, "update"), {"thread_id": "t1"})
        await on_thread_update(ctx(user, "update"), {"thread_id": "t1", "action": "interrupt"})
        with pytest.raises(Auth.exceptions.HTTPException):
            await on_store(ctx(user, "put"), {})
        await on_store(ctx(user, "get"), {})


def test_the_langgraph_server_mounts_metrics_behind_the_token():
    """`langgraph dev` and `langgraph build` serve `capstone.api:app` with our auth, so
    Prometheus scrapes `/capstone/metrics` on the server port with the operator bearer token."""
    config = json.loads((Path(__file__).parents[1] / "langgraph.json").read_text("utf-8"))
    assert config["http"] == {"app": "capstone.api:app", "enable_custom_route_auth": True}
    assert config["auth"]["path"] == "capstone.auth:auth"
    assert "/capstone/metrics" in {route.path for route in app.routes}
