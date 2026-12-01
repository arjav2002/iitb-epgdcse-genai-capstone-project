import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from langgraph.store.memory import InMemoryStore

from capstone import memory
from capstone.api import app, store


@pytest.fixture
def client():
    memory_store = InMemoryStore()
    app.dependency_overrides[store] = lambda: memory_store
    with TestClient(app) as http:
        yield http, memory_store
    app.dependency_overrides.clear()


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
