import importlib.util
import os
import sys
from pathlib import Path

import pytest
from dotenv import dotenv_values

from capstone import cli


@pytest.fixture
def startup(tmp_path, monkeypatch):
    source = Path(__file__).resolve().parents[1] / "scripts" / "start.py"
    spec = importlib.util.spec_from_file_location("capstone_start", source)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "__file__", str(tmp_path / "scripts" / "start.py"))
    return module


def native_python(root):
    return (
        root
        / ".venv"
        / ("Scripts" if os.name == "nt" else "bin")
        / ("python.exe" if os.name == "nt" else "python")
    )


def test_initializer_creates_private_native_settings(startup, tmp_path, capsys):
    startup.main(["--init-only"])

    values = dotenv_values(tmp_path / ".env")
    output = capsys.readouterr().out
    assert values["CAPSTONE_DATABASE_URL"] == ""
    assert "CAPSTONE_DB_PASSWORD" not in values
    assert values["CAPSTONE_MODEL_KEY"] == ""
    assert (tmp_path / "data").is_dir()
    for name in [
        "CAPSTONE_API_TOKEN",
        "CAPSTONE_READ_TOKEN",
        "CAPSTONE_ACTION_TOKEN",
        "CAPSTONE_APPROVAL_SECRET",
    ]:
        assert len(values[name]) >= 32
        assert values[name] not in output
    if os.name != "nt":
        assert (tmp_path / ".env").stat().st_mode & 0o777 == 0o600


def test_initializer_preserves_existing_settings(startup, tmp_path):
    existing = (
        "CAPSTONE_MODEL_KEY=local-test-key\nCAPSTONE_DATABASE_URL=postgresql://localhost/test\n"
    )
    (tmp_path / ".env").write_text(existing, encoding="utf-8")

    startup.main(["--init-only"])

    assert (tmp_path / ".env").read_text(encoding="utf-8") == existing


def test_native_start_requires_synced_environment(startup):
    with pytest.raises(SystemExit, match="uv sync --locked"):
        startup.main([])


def test_native_start_migrates_before_serving(startup, tmp_path, monkeypatch):
    python = native_python(tmp_path)
    python.parent.mkdir(parents=True)
    python.touch()
    calls = []

    def run(command, *, cwd):
        calls.append((command, cwd))
        return 0

    monkeypatch.setattr(startup.subprocess, "call", run)
    startup.main([])

    assert calls == [
        ([str(python), "-m", "capstone.cli", "migrate"], tmp_path),
        ([str(python), "-m", "capstone.cli", "serve"], tmp_path),
    ]


def test_native_start_stops_after_failed_migration(startup, tmp_path, monkeypatch):
    python = native_python(tmp_path)
    python.parent.mkdir(parents=True)
    python.touch()
    calls = []

    def fail(command, *, cwd):
        calls.append(command)
        return 7

    monkeypatch.setattr(startup.subprocess, "call", fail)
    with pytest.raises(SystemExit) as failure:
        startup.main([])

    assert failure.value.code == 7
    assert calls == [[str(python), "-m", "capstone.cli", "migrate"]]


def test_migration_requires_explicit_database_url(monkeypatch):
    monkeypatch.delenv("CAPSTONE_DATABASE_URL", raising=False)
    monkeypatch.setattr(cli, "load_dotenv", lambda: None)
    monkeypatch.setattr(sys, "argv", ["capstone", "migrate"])

    with pytest.raises(RuntimeError, match="CAPSTONE_DATABASE_URL is required"):
        cli.main()
