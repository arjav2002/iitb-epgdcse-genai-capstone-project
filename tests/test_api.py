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
