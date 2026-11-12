"""One versioned config file holds prompts, model IDs, agents, MCP servers, switches, and
the experiments. An experiment is a named table of overrides in the same file."""

import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Models(Strict):
    default: str
    judge: str = ""
    """An LLM judge from a different model family than `default`."""
    guard: str = ""
    """A safety classifier, for example Llama Guard. Empty: no classifier."""
    max_tokens: int = 4000
    timeout: int = 90


class Budget(Strict):
    model_calls: int = 10
    """Model calls in one agent run."""
    tool_calls: int = 6
    """Calls of each tool in one agent run."""
    revision_rounds: int = 2
    replans: int = 1


class Features(Strict):
    critic: bool = True
    guardrails: bool = True
    lessons: bool = True
    policy_gate: bool = True
    """Code rules that can block a result. With the gate off, the action step never writes."""


class Tracing(Strict):
    backend: Literal["none", "langsmith", "langfuse"] = "none"
    project: str = "capstone"
    """The LangSmith project. Langfuse takes the project from its keys."""


class Fixed(Strict):
    """C0: call these read tools once with the request, then make one model call."""

    tools: list[str] = []
    query_argument: str = "query"


class Memory(Strict):
    trim_tool_tokens: int = 30000
    """Short-term memory: clear older tool results above this many tokens."""
    max_lessons: int = 3
    playbook: str = ""
    """A frozen playbook name. Empty: use the approved lessons as they are now."""


class Agent(Strict):
    description: str
    prompt: str
    tools: list[str] = []
    """The only tools that this agent may call."""


class Settings(Strict):
    version: str
    experiment: str = ""
    """The experiment applied by `load_settings`. Empty: the base values."""
    experiments: dict[str, dict[str, Any]] = {}
    """Named overrides in the same file, for example E1 to E4. Select one with --experiment."""
    graph: Literal["fixed", "single", "team"] = "team"
    """C0 fixed workflow, C1 single agent, or C2 supervisor and specialists."""
    database: str = "artifacts/capstone.sqlite"
    """A SQLite file, or a postgresql:// URL, for checkpoints and the long-term store."""
    models: Models
    budget: Budget = Budget()
    features: Features = Features()
    memory: Memory = Memory()
    tracing: Tracing = Tracing()
    prompts: dict[str, str]
    agents: dict[str, Agent] = Field(min_length=1)
    servers: dict[str, dict[str, Any]] = {}
    """MCP connections, passed unchanged to `MultiServerMCPClient`. For example
    `{transport = "stdio", command = "python", args = [...]}` in development, or
    `{transport = "streamable_http", url = "http://knowledge:8000/mcp"}` in Docker."""
    fixed: Fixed = Fixed()
    policies: list[str] = []
    """Policy rules as `module:function`. Each takes the state and returns violations."""
    action_tools: list[str] = []
    """Write tools that the action step may call after a person approves the exact payload."""
    approval_argument: str = ""
    """If set, the action step sends the approved payload hash in this tool argument, so the
    write server can check it again."""


def merge(base: dict, override: dict) -> dict:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_settings(path: Path | str = "configs/base.toml", experiment: str = "") -> Settings:
    """Load the one config. An experiment applies its named override table on top."""
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    if experiment:
        experiments = data.get("experiments", {})
        if experiment not in experiments:
            raise KeyError(f"unknown experiment {experiment!r}; known: {sorted(experiments)}")
        override = experiments[experiment]
        if "experiments" in override:
            raise ValueError("an experiment cannot define experiments")
        data = merge(data, override)
    return Settings.model_validate({**data, "experiment": experiment})
