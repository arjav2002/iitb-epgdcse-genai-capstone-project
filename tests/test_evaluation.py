import json

import pytest
from conftest import make_case

import capstone.modules.deliberation.services.evaluation as evaluation
from capstone.core.runtime import create_runtime


async def test_structural_evaluation_and_threshold(settings, tmp_path, monkeypatch):
    def memory_runtime(config):
        return create_runtime(config, memory=True)

    monkeypatch.setattr(evaluation, "create_runtime", memory_runtime)
    source, output = tmp_path / "labels.jsonl", tmp_path / "results.jsonl"
    labeled = {
        "id": "wiring",
        "split": "development",
        "family": "wiring",
        "input": make_case().request.model_dump(mode="json"),
        "expected_status": "NEEDS_EVIDENCE",
    }
    source.write_text(json.dumps(labeled), encoding="utf-8")
    await evaluation.evaluate(settings, source, output, 1)
    rows = [json.loads(line) for line in output.read_text().splitlines()]
    assert rows[0]["success"]
    assert rows[0]["model_cost"] is None
    assert rows[-1]["summary"]["cases"] == 1
    labeled["expected_status"] = "READY"
    source.write_text(json.dumps(labeled), encoding="utf-8")
    with pytest.raises(SystemExit, match="threshold failed"):
        await evaluation.evaluate(settings, source, output, 1)
    assert not json.loads(output.read_text().splitlines()[0])["success"]


async def test_labels_cannot_be_in_mcp_roots(settings, tmp_path):
    settings.files.roots = {"data": str(tmp_path)}
    with pytest.raises(ValueError, match="outside all MCP"):
        await evaluation.evaluate(settings, tmp_path / "labels.jsonl", tmp_path / "out.jsonl", 1)
