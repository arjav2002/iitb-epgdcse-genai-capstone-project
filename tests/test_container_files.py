"""Static checks for the optional container files; Docker itself is not required."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def allowed_paths() -> set[str]:
    lines = (ROOT / ".dockerignore").read_text("utf-8").splitlines()
    rules = [line.strip() for line in lines if line.strip() and not line.startswith("#")]
    assert rules[0] == "*", "the build context must be an allowlist"
    return {rule[1:].rstrip("/") for rule in rules if rule.startswith("!")}


def test_dockerfile_copies_only_allowlisted_paths_that_exist():
    allowed = allowed_paths()
    dockerfile = (ROOT / "Dockerfile").read_text("utf-8")
    sources = []
    for line in dockerfile.splitlines():
        match = re.match(r"COPY\s+(?!--from)(.+)\s+\S+$", line)
        if match:
            sources.extend(match.group(1).split())
    assert sources
    for source in sources:
        assert source in allowed, source
        assert (ROOT / source).exists(), source


def test_build_context_excludes_secrets_and_local_data():
    allowed = allowed_paths()
    for private in (".env", "artifacts", "cases", ".venv", ".git", "data"):
        assert private not in allowed
    assert "ENV CAPSTONE_MODEL_KEY" not in (ROOT / "Dockerfile").read_text("utf-8")
