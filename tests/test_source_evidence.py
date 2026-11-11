"""Offline tests for the read-only repository snapshot and its MCP tools."""

import json
import os
from types import SimpleNamespace

import pytest
from fastmcp import Client
from pydantic import ValidationError

from capstone.modules.tools.controllers import source_evidence
from capstone.modules.tools.controllers.source_evidence import (
    EvidenceError,
    EvidenceStore,
    ListArguments,
    ReadArguments,
    RepositoryLimits,
    SearchArguments,
    build_evidence_server,
    parse_cve_record,
    relative_path,
)

SOURCE = "def check(value):\n    return value == 'safe'\n"


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "repo"
    folder.mkdir()
    (folder / "module.py").write_text(SOURCE, encoding="utf-8", newline="\n")
    (tmp_path / "held-out.txt").write_text("NOT FOR MODELS", encoding="utf-8")
    return folder


async def test_mcp_tools_are_manifest_only_and_structured(repo):
    async with Client(build_evidence_server(EvidenceStore(repo))) as client:
        listed = await client.call_tool("code_list_files", {})
        assert listed.structured_content["data"]["files"][0]["path"] == "module.py"
        found = await client.call_tool("code_search", {"query": "return"})
        assert found.structured_content["data"]["matches"][0]["line"] == 2
        literal = await client.call_tool("code_search", {"query": ".*"})
        assert literal.structured_content["data"]["matches"] == []
        for path in (
            "../held-out.txt",
            "C:/outside.txt",
            "/etc/passwd",
            ".git/config",
            "unlisted.py",
            "a\\b.py",
        ):
            result = await client.call_tool("code_read_file", {"path": path})
            assert result.structured_content["error"] is not None
            assert "NOT FOR MODELS" not in json.dumps(result.structured_content)
        invalid = await client.call_tool(
            "code_read_file", {"path": "module.py", "start_line": 1, "end_line": 101}
        )
        assert invalid.structured_content == {"error": "invalid_tool_arguments", "data": None}


async def test_search_can_be_scoped_to_a_file_or_directory(repo):
    (repo / "pkg").mkdir()
    (repo / "pkg" / "inner.py").write_text("return 2\n", encoding="utf-8")
    async with Client(build_evidence_server(EvidenceStore(repo))) as client:
        for path in ("pkg", "pkg/"):
            found = await client.call_tool("code_search", {"query": "return", "path": path})
            matches = found.structured_content["data"]["matches"]
            assert [match["path"] for match in matches] == ["pkg/inner.py"]
        one = await client.call_tool("code_search", {"query": "return", "path": "module.py"})
        assert one.structured_content["data"]["matches"][0]["path"] == "module.py"
        missing = await client.call_tool("code_search", {"query": "return", "path": "pk"})
        assert missing.structured_content["error"] == "path_not_in_manifest"
        escape = await client.call_tool("code_search", {"query": "return", "path": "../x"})
        assert escape.structured_content["error"] == "invalid_relative_path"


@pytest.mark.parametrize(
    "path",
    [
        "../module.py",
        "./module.py",
        "a/../module.py",
        "a//b.py",
        ".git/config",
        "dir/.hidden",
        "C:/module.py",
        "module.py:stream",
        "/module.py",
        "a\\b.py",
        "CON",
        "a/NUL.txt",
        "a/COM1",
        "module.py.",
        "module.py ",
    ],
)
def test_invalid_manifest_paths(path):
    with pytest.raises(EvidenceError):
        relative_path(path)


def test_repository_scan_is_generic_and_skips_unsafe_entries(repo):
    (repo / ".git").mkdir()
    (repo / ".git" / "config").write_text("[remote]", encoding="utf-8")
    (repo / ".env").write_text("SECRET=1", encoding="utf-8")
    (repo / "node_modules" / "lib").mkdir(parents=True)
    (repo / "node_modules" / "lib" / "index.js").write_text("x", encoding="utf-8")
    (repo / "image.png").write_bytes(b"\x89PNG\x00\x01")
    (repo / "big.txt").write_text("x" * 2048, encoding="utf-8")
    (repo / "src" / "deep").mkdir(parents=True)
    (repo / "src" / "deep" / "view.html").write_text("<p>{{ v }}</p>\n", encoding="utf-8")
    limits = RepositoryLimits(max_file_bytes=1024, exclude_dirs=["node_modules"])
    store = EvidenceStore(repo, limits)
    assert [entry.path for entry in store.manifest.files] == ["module.py", "src/deep/view.html"]
    assert store.skipped == {"hidden": 2, "excluded_directory": 1, "non_text": 1, "oversized": 1}
    listing = store.list_files()
    assert listing.total == 2 and listing.next_offset is None
    nested = store.list_files(ListArguments(directory="src"))
    assert [item.path for item in nested.files] == ["src/deep/view.html"]
    with pytest.raises(EvidenceError):
        store.list_files(ListArguments(directory="../evaluator"))


def test_repository_listing_is_paginated(repo):
    for index in range(250):
        (repo / f"file{index:03}.txt").write_text("line\n", encoding="utf-8")
    store = EvidenceStore(repo)
    first = store.list_files()
    assert len(first.files) == 200 and first.total == 251 and first.next_offset == 200
    second = store.list_files(ListArguments(offset=200))
    assert len(second.files) == 51 and second.next_offset is None


@pytest.mark.parametrize("change", ["empty", "file_limit"])
def test_repository_limits(repo, change):
    if change == "empty":
        (repo / "module.py").unlink()
    else:
        (repo / "second.py").write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(EvidenceError):
        EvidenceStore(repo, RepositoryLimits(max_files=1))


def test_raw_cve_record_is_parsed_without_change():
    raw = b'{"cveMetadata": {"cveId": "CVE-2099-12345"}, "unknownField": [1, 2.50, null]}'
    assert parse_cve_record(raw) == json.loads(raw)
    for bad in (b"not json", b'{"cveMetadata": {}}', b'{"cveMetadata": {"cveId": "X"}}'):
        with pytest.raises(EvidenceError):
            parse_cve_record(bad)


def test_source_symlink_skipped_and_link_root_rejected(repo, tmp_path):
    link = repo / "linked.py"
    try:
        link.symlink_to(tmp_path / "held-out.txt")
    except OSError:
        pytest.skip("This Windows account cannot create symbolic links.")
    store = EvidenceStore(repo)
    assert "linked.py" not in store.texts and store.skipped["link"] == 1
    root_link = tmp_path / "repo-link"
    root_link.symlink_to(repo, target_is_directory=True)
    with pytest.raises(EvidenceError, match="links_not_allowed"):
        EvidenceStore(root_link)


@pytest.mark.parametrize("attribute", [2, 1024])
def test_hidden_or_reparse_source_skipped_without_link_privileges(repo, monkeypatch, attribute):
    (repo / "other.py").write_text("y = 2\n", encoding="utf-8")
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        info = real_lstat(path, *args, **kwargs)
        if os.path.basename(path) != "module.py":
            return info
        return SimpleNamespace(
            st_mode=info.st_mode,
            st_size=info.st_size,
            st_dev=info.st_dev,
            st_ino=info.st_ino,
            st_file_attributes=attribute,
        )

    monkeypatch.setattr(source_evidence.os, "lstat", lstat)
    store = EvidenceStore(repo)
    assert "module.py" not in store.texts and "other.py" in store.texts


def test_snapshot_is_frozen_in_memory(repo):
    store = EvidenceStore(repo)
    (repo / "module.py").write_text("changed")
    assert store.texts["module.py"] == SOURCE


def test_tool_response_and_query_bounds(repo):
    store = EvidenceStore(repo)
    result = store.search(SearchArguments(query="value", limit=1))
    assert result.truncated and len(result.matches) == 1
    store.lines["module.py"] = ["x" * 40001]
    with pytest.raises(EvidenceError, match="tool_response_too_large"):
        store.read_file(ReadArguments(path="module.py", end_line=1))
    for query in ("", " ", "line\nbreak", "x" * 201):
        with pytest.raises(ValidationError):
            SearchArguments(query=query)


def test_cited_text_accepts_exact_and_layout_only_differences(repo):
    store = EvidenceStore(repo)
    assert store.cited_text("module.py", 2, 2, "return value") == "return value"
    whole = "def check(value):\n    return value == 'safe'"
    assert store.cited_text("module.py", 1, 2, "def check(value):\nreturn value == 'safe'") == whole
    with pytest.raises(ValueError, match="Those lines are"):
        store.cited_text("module.py", 1, 1, "return value")
    with pytest.raises(ValueError):
        store.cited_text("missing.py", 1, 1, "x")
