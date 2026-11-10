import os
from uuid import uuid4

import pytest
from conftest import seed

from capstone.core.runtime import create_runtime
from capstone.modules.deliberation.models.decision import ReviewRequest


@pytest.mark.skipif(
    not os.environ.get("CAPSTONE_DATABASE_URL"), reason="Requires migrated Postgres with pgvector."
)
async def test_postgres_checkpoint_resume_and_approved_write(settings):
    case_id = str(uuid4())
    async with create_runtime(settings) as runtime:
        await seed(runtime, case_id=case_id)
        pending = await runtime.run("local", case_id)
        assert pending.status == "awaiting_review"
    # A new runtime has no in-process state from the first run.
    async with create_runtime(settings) as resumed:
        stored = await resumed.repository.get_case("local", case_id)
        assert stored.payload_hash == pending.payload_hash
        complete = await resumed.review(
            "local",
            case_id,
            ReviewRequest(
                action="approve",
                payload_hash=stored.payload_hash,
                reason="Persistence test only.",
            ),
            "test-reviewer",
        )
        assert complete.status == "recorded"
        assert complete.record_id
        assert any(
            item["id"] == case_id
            for item in await resumed.memory("local", tags={"scope": "wiring"})
        )
