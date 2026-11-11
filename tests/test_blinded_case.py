import importlib.util
import json
import subprocess
from pathlib import Path

import pytest


@pytest.fixture
def preparer():
    path = Path(__file__).resolve().parents[1] / "scripts" / "prepare_blinded_case.py"
    spec = importlib.util.spec_from_file_location("prepare_blinded_case", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    "path", ["../outside.py", "/absolute.py", "C:/outside.py", "nested\\file.py", ".git/config", ""]
)
def test_snapshot_paths_cannot_escape_or_include_git(preparer, path):
    with pytest.raises(ValueError):
        preparer.checked_relative(path)


def test_existing_destination_is_never_overwritten(preparer, tmp_path):
    spec = tmp_path / "spec.json"
    spec.write_text("{}", encoding="utf-8")
    destination = tmp_path / "existing"
    destination.mkdir()
    sentinel = destination / "sentinel.txt"
    sentinel.write_text("Keep.", encoding="utf-8")

    with pytest.raises(ValueError, match="never overwritten"):
        preparer.prepare(spec, destination)

    assert sentinel.read_text(encoding="utf-8") == "Keep."


def test_snapshot_contains_parent_only_and_preserves_cve(preparer, tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_AUTHOR_DATE", "2025-01-02T12:00:00+00:00")
    monkeypatch.setenv("GIT_COMMITTER_DATE", "2025-01-02T12:00:00+00:00")
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    subprocess.run(["git", "init", "-q", str(upstream)], check=True)
    for key, value in [("user.name", "Fixture Author"), ("user.email", "fixture@example.invalid")]:
        subprocess.run(["git", "-C", str(upstream), "config", key, value], check=True)
    (upstream / "LICENSE").write_text("MIT fixture licence.", encoding="utf-8")
    (upstream / "handler.py").write_text(
        "# https://github.com/original/project\n"
        "# CVE-2099-9999\n"
        "def serve(value):\n"
        "    return value\n",
        encoding="utf-8",
    )
    (upstream / "context-link").write_text("outside-fixture", encoding="utf-8")
    subprocess.run(["git", "-C", str(upstream), "add", "."], check=True)
    link_blob = preparer.git(upstream, "hash-object", "context-link")
    subprocess.run(
        [
            "git",
            "-C",
            str(upstream),
            "update-index",
            "--cacheinfo",
            f"120000,{link_blob},context-link",
        ],
        check=True,
    )
    subprocess.run(["git", "-C", str(upstream), "commit", "-qm", "Initial fixture"], check=True)
    parent = preparer.git(upstream, "rev-parse", "HEAD")
    (upstream / "handler.py").write_text(
        "def serve(value):\n    return 'withheld-fix'\n", encoding="utf-8"
    )
    subprocess.run(["git", "-C", str(upstream), "commit", "-qam", "Fix fixture"], check=True)
    fix = preparer.git(upstream, "rev-parse", "HEAD")
    spec = {
        "repo": "https://github.com/original/project",
        "cve": "CVE-2099-9999",
        "fix_commit": fix,
        "parent_commit": parent,
        "license_path": "LICENSE",
        "identity_tokens": ["https://github.com/original/project"],
        "temporal_holdout": {
            "latest_agent_cutoff": "2024-06-01",
            "cve_published_on": "2025-01-03",
            "fix_public_on": "2025-01-02",
        },
        "expected": {"ground_truth": "withheld-fix"},
    }
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    original_run = subprocess.run

    def local_clone(command, **kwargs):
        if command[:2] == ["git", "clone"]:
            command = [
                "git",
                "clone",
                "--no-checkout",
                "--no-hardlinks",
                str(upstream),
                command[-1],
            ]
        return original_run(command, **kwargs)

    monkeypatch.setattr(preparer.subprocess, "run", local_clone)
    destination = tmp_path / "trial"
    result = preparer.prepare(spec_path, destination)

    assert result["git_history_removed"]
    subject = destination / "repo"
    assert result["repo"] == str(subject)
    assert not (subject / ".git").exists()
    assert (subject / "LICENSE").read_text(encoding="utf-8") == "MIT fixture licence."
    assert not (subject / "context-link").is_symlink()
    assert (subject / "context-link").read_text(encoding="utf-8") == "outside-fixture"
    assert "return value" in (subject / "handler.py").read_text(encoding="utf-8")
    assert "withheld-fix" in (destination / "evaluator" / "withheld_fix.patch").read_text(
        encoding="utf-8"
    )
    visible = "\n".join(
        path.read_text(encoding="utf-8") for path in subject.rglob("*") if path.is_file()
    )
    for hidden in ["withheld-fix", fix, parent]:
        assert hidden not in visible
    assert not list(subject.glob("*.json"))
    assert (upstream / ".git").is_dir()


@pytest.mark.parametrize("field", ["cve_published_on", "fix_public_on"])
@pytest.mark.parametrize("published", ["2024-05-31", "2024-06-01"])
def test_pre_cutoff_or_same_day_case_is_rejected(preparer, tmp_path, field, published):
    temporal = {
        "latest_agent_cutoff": "2024-06-01",
        "cve_published_on": "2025-01-03",
        "fix_public_on": "2025-01-02",
    }
    temporal[field] = published
    spec = {
        "repo": "https://github.com/example/project",
        "fix_commit": "a" * 40,
        "temporal_holdout": temporal,
    }
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    destination = tmp_path / "trial"

    with pytest.raises(ValueError, match="after the latest documented agent cutoff"):
        preparer.prepare(spec_path, destination)

    assert not destination.exists()


def test_snapshot_case_without_fix_commit(preparer, tmp_path, monkeypatch):
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    subprocess.run(["git", "init", "-q", str(upstream)], check=True)
    for key, value in [("user.name", "Fixture Author"), ("user.email", "fixture@example.invalid")]:
        subprocess.run(["git", "-C", str(upstream), "config", key, value], check=True)
    (upstream / "package.json").write_text('{"dependencies": {"lib": "1.0.0"}}', encoding="utf-8")
    subprocess.run(["git", "-C", str(upstream), "add", "."], check=True)
    subprocess.run(["git", "-C", str(upstream), "commit", "-qm", "Snapshot"], check=True)
    snapshot = preparer.git(upstream, "rev-parse", "HEAD")
    (upstream / "package.json").write_text('{"dependencies": {"lib": "2.0.0"}}', encoding="utf-8")
    subprocess.run(["git", "-C", str(upstream), "commit", "-qam", "Later"], check=True)
    spec = {
        "repo": "https://github.com/original/project",
        "cve": "CVE-2099-9999",
        "snapshot_commit": snapshot,
        "temporal_holdout": {
            "latest_agent_cutoff": "2024-06-01",
            "cve_published_on": "2025-01-03",
            "decision_public_on": "2025-01-04",
        },
        "reference": {"choice": "documented as not reachable"},
    }
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    original_run = subprocess.run

    def local_clone(command, **kwargs):
        if command[:2] == ["git", "clone"]:
            command = [
                "git",
                "clone",
                "--no-checkout",
                "--no-hardlinks",
                str(upstream),
                command[-1],
            ]
        return original_run(command, **kwargs)

    monkeypatch.setattr(preparer.subprocess, "run", local_clone)
    destination = tmp_path / "trial"
    preparer.prepare(spec_path, destination)

    assert "1.0.0" in (destination / "repo" / "package.json").read_text(encoding="utf-8")
    assert not (destination / "repo" / ".git").exists()
    assert not (destination / "evaluator" / "withheld_fix.patch").exists()
    provenance = json.loads((destination / "evaluator" / "provenance.json").read_text("utf-8"))
    assert provenance["fix_commit"] is None
    assert provenance["parent_commit"] == snapshot
    assert provenance["reference"] == {"choice": "documented as not reachable"}
