from pathlib import Path

import pytest

from capstone.core.config import Rule, load_settings
from capstone.core.runtime import create_runtime
from capstone.modules.deliberation.models.decision import CaseRecord, DecisionRequest, Option
from capstone.modules.knowledge.models.passage import Passage


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    monkeypatch.chdir(Path(__file__).resolve().parents[1])
    monkeypatch.setenv("CAPSTONE_APPROVAL_SECRET", "test-signing-secret-" * 4)
    monkeypatch.setenv("CAPSTONE_API_TOKEN", "test-api-token")
    monkeypatch.setenv("CAPSTONE_READ_TOKEN", "test-read-token")
    monkeypatch.setenv("CAPSTONE_ACTION_TOKEN", "test-action-token")
    monkeypatch.setenv("CAPSTONE_TENANT_ID", "local")


@pytest.fixture
def settings():
    config = load_settings()
    config.transport = "inprocess"
    config.rules = [Rule(id="ready", path="facts.ready", op="eq", expected=True)]
    return config


def make_case(case_id="case", tenant="local"):
    return CaseRecord(
        id=case_id,
        tenant_id=tenant,
        request=DecisionRequest(
            question="Review the wiring example.",
            options=[
                Option(id="one", title="One", facts={"ready": True}),
                Option(id="two", title="Two", facts={"ready": False}),
            ],
            tags={"scope": "wiring"},
        ),
    )


async def seed(runtime, case_id="case", tenant="local", evidence=True):
    await runtime.repository.save_case(make_case(case_id, tenant))
    if evidence:
        embedder = runtime.tools.services.retriever.embedder
        text = "This wiring example supplies evidence for a test, not a real decision."
        await runtime.repository.put_passages(
            [
                Passage(
                    id="passage",
                    tenant_id=tenant,
                    source="test",
                    date="2026-01-01",
                    version="1",
                    text=text,
                    embedding=await embedder.embed(text),
                    embedding_model=embedder.model_id,
                ),
            ]
        )


@pytest.fixture
async def runtime(settings):
    async with create_runtime(settings, memory=True) as value:
        await seed(value)
        yield value
