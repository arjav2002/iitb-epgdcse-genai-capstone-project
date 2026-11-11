"""The workflow state. Model outputs are stored as plain dicts."""

from typing import Any, TypedDict


class InputState(TypedDict):
    cve: str
    """A CVE ID to fetch, or the path of a saved raw CVE JSON record."""
    repo: str
    """The repository folder to assess."""


class State(InputState, total=False):
    cve_record: dict
    manifest_sha256: str
    repository: dict
    plan: dict
    proposal: dict
    security: dict
    compatibility: dict
    operations: dict
    critique: dict
    decision: dict
    round: int
    revision_context: list
    human_decision: Any
