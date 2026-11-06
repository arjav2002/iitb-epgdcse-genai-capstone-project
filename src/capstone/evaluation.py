import json
import os
import statistics
import time
from pathlib import Path
from uuid import uuid4

import httpx
from pydantic import ValidationError

from capstone.runtime import create_runtime
from capstone.schemas import CaseRecord, DecisionRequest, StrictModel
from capstone.security import DomainError


class LabeledCase(StrictModel):
    id: str
    split: str
    family: str
    input: DecisionRequest
    expected_status: str


async def evaluate(settings, source: Path, output: Path, threshold: float):
    if not 0 <= threshold <= 1:
        raise ValueError("The threshold must be between zero and one.")
    if any(
        source.resolve().is_relative_to(Path(root).resolve())
        for root in settings.files.roots.values()
    ):
        raise ValueError("Keep labeled cases outside all MCP file roots.")
    # Labels stay in this process. Only the input reaches agents and tools.
    cases = [
        LabeledCase.model_validate_json(line)
        for line in source.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not cases:
        raise ValueError("Provide labeled cases. No benchmark data is bundled.")
    isolated = settings.model_copy(deep=True)
    isolated.features.simulation = True
    results = []
    tenant = os.environ.get("CAPSTONE_TENANT_ID", "local")
    async with create_runtime(isolated) as runtime:
        for labeled in cases:
            record = CaseRecord(
                id=str(uuid4()),
                tenant_id=tenant,
                request=labeled.input,
            )
            await runtime.repository.save_case(record)
            start = time.monotonic()
            error = None
            try:
                record = await runtime.run(tenant, record.id)
            except (DomainError, ValidationError, httpx.HTTPError) as failure:
                error = failure.code if isinstance(failure, DomainError) else type(failure).__name__
                record = await runtime.repository.get_case(tenant, record.id)
            results.append(
                {
                    "id": labeled.id,
                    "split": labeled.split,
                    "family": labeled.family,
                    "status": record.status,
                    "payload_status": record.payload.status if record.payload else None,
                    "success": not error
                    and (record.payload.status if record.payload else record.status)
                    == labeled.expected_status,
                    "error": error,
                    "latency_seconds": time.monotonic() - start,
                    "model_cost": None,
                }
            )
    latencies = sorted(result["latency_seconds"] for result in results)
    summary = {
        "cases": len(results),
        "successes": sum(result["success"] for result in results),
        "errors": sum(result["error"] is not None for result in results),
        "median_seconds": statistics.median(latencies),
        "p95_seconds": latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))],
        "notes": "Structural checks only. Quality, judge calibration, and cost need real labels.",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        "\n".join(json.dumps(result) for result in results)
        + "\n"
        + json.dumps({"summary": summary})
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary, indent=2))
    if summary["successes"] / len(results) < threshold:
        raise SystemExit("Evaluation threshold failed.")
