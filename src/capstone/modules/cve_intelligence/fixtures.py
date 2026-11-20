from capstone.modules.cve_intelligence.services.mcp_tools import advisory_scope, case_scope
from capstone.modules.deliberation.models.decision import CaseRecord, DecisionRequest
from capstone.modules.knowledge.services.ingestion import index_text

DEMO_CVE_ID = "CVE-2099-0001"
DEMO_CASE_ID = "00000000-0000-4000-8000-000000000001"
DEMO_DATE = "2099-01-01"


def example_case(tenant: str, case_id: str = DEMO_CASE_ID) -> CaseRecord:
    return CaseRecord(
        id=case_id,
        tenant_id=tenant,
        request=DecisionRequest.model_validate(
            {
                "question": "How can we patch the synthetic finance service and keep it available?",
                "options": [
                    {
                        "id": "rolling",
                        "title": "Roll one replica at a time",
                        "rollout": {
                            "minimum_healthy_replicas": 2,
                            "containment_minutes": 5,
                            "patch_complete_minutes": 60,
                            "rollback_plan": "Restore the previous image.",
                        },
                    },
                    {
                        "id": "offline",
                        "title": "Take all replicas offline",
                        "rollout": {
                            "minimum_healthy_replicas": 0,
                            "containment_minutes": 5,
                            "patch_complete_minutes": 45,
                            "rollback_plan": "Restore the previous image.",
                        },
                    },
                ],
                "cve": {
                    "cve_id": DEMO_CVE_ID,
                    "assets": [
                        {
                            "product": "sample-logging",
                            "version": "1.0",
                            "configuration": "Three finance replicas in the demo environment.",
                        }
                    ],
                    "constraints": {
                        "minimum_healthy_replicas": 2,
                        "containment_deadline_minutes": 10,
                        "patch_deadline_minutes": 75,
                        "rollback_required": True,
                    },
                },
            }
        ),
    )


async def seed_example(services, tenant: str, case_id: str = DEMO_CASE_ID) -> CaseRecord:
    repository = services.repository
    embedder = services.retriever.embedder
    record = example_case(tenant, case_id)
    await repository.save_case(record)
    source = "fixture:sample-logging-advisory"
    passages = await index_text(
        repository,
        embedder,
        tenant,
        advisory_scope(DEMO_CVE_ID),
        source=source,
        date=DEMO_DATE,
        version="1",
        text="Synthetic advisory for sample-logging 1.0. The demo patch is version 1.1.",
    )
    await repository.save_advisory(
        tenant,
        DEMO_CVE_ID,
        {
            "cve_id": DEMO_CVE_ID,
            "source": source,
            "publisher": "Synthetic fixture",
            "coverage": "Demo assets only",
            "retrieved_at": DEMO_DATE,
            "version": "1",
            "passage_ids": [p.id for p in passages],
        },
    )
    await index_text(
        repository,
        embedder,
        tenant,
        case_scope(case_id),
        source="fixture:finance-runbook",
        date=DEMO_DATE,
        version="1",
        text="The finance runbook requires two healthy replicas during a rolling patch.",
    )
    return record
