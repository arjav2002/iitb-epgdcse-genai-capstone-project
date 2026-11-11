"""Helpers for the model, the repository snapshot, and the code tools."""

import os
import sys
from functools import lru_cache
from pathlib import Path

from langchain.chat_models import init_chat_model
from langchain_core.language_models import BaseChatModel
from langchain_mcp_adapters.client import MultiServerMCPClient

from capstone.modules.tools.controllers.source_evidence import EvidenceStore, RepositoryLimits
from capstone.workflow.context import Context


def load_chat_model(context: Context) -> BaseChatModel:
    return init_chat_model(
        context.model,
        model_provider="openrouter",
        api_key=os.environ["CAPSTONE_MODEL_KEY"],
        temperature=0,
        max_tokens=context.max_tokens,
        timeout=90,
        # Use only the named model on a provider that supports every request parameter.
        openrouter_provider={"allow_fallbacks": False, "require_parameters": True},
    )


def exclude_dirs(context: Context) -> list[str]:
    return [name for name in context.exclude_dirs.split(",") if name]


@lru_cache(maxsize=4)
def load_repository(repo: str, excluded: tuple[str, ...]) -> EvidenceStore:
    return EvidenceStore(Path(repo), RepositoryLimits(exclude_dirs=list(excluded)))


def code_tools_client(repo: str, context: Context, manifest_sha256: str) -> MultiServerMCPClient:
    """The read-only code tools, served by a separate process over stdio."""
    args = ["-m", "capstone.modules.tools.controllers.source_evidence", repo]
    args += ["--manifest-sha256", manifest_sha256]
    for name in exclude_dirs(context):
        args += ["--exclude-dir", name]
    return MultiServerMCPClient(
        {"code": {"transport": "stdio", "command": sys.executable, "args": args}}
    )
