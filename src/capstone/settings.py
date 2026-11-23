"""Settings come from one versioned JSON file: model IDs, MCP servers, budgets, and switches.

Agents and prompts are code (`capstone.team`); `team` names the team to use. The graph shape is
code (`capstone.graph`). Unknown keys fail, so a typing error in the file is not ignored."""

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, model_validator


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
    """Seconds for one model request."""


class Provider(Strict):
    """Where a model runs. Every provider has the OpenAI-style HTTP API."""

    kind: Literal["openrouter", "openai"] = "openai"
    """`openrouter` uses the OpenRouter chat client. `openai` is any OpenAI-compatible server,
    for example Ollama, vLLM, or LM Studio on this machine."""
    base_url: str
    api_key_env: str = ""
    """The environment variable that holds the API key. Empty: the server needs no key."""


OPENROUTER = Provider(
    kind="openrouter", base_url="https://openrouter.ai/api/v1", api_key_env="OPENROUTER_API_KEY"
)


class Inference(Strict):
    provider: str = "openrouter"
    """The provider of every model that `models` does not name."""
    providers: dict[str, Provider] = {"openrouter": OPENROUTER}
    models: dict[str, str] = {}
    """Model ID -> provider, for the models that run somewhere else."""

    @model_validator(mode="after")
    def providers_exist(self):
        unknown = sorted({self.provider, *self.models.values()} - set(self.providers))
        if unknown:
            raise ValueError(f"unknown inference providers: {unknown}")
        return self

    def route(self, model: str) -> tuple[str, Provider]:
        name = self.models.get(model, self.provider)
        return name, self.providers[name]


class Budget(Strict):
    model_calls: int = 10
    """Model calls in one agent run."""
    tool_calls: int = 6
    """Calls of each tool in one agent run."""
    revision_rounds: int = 2
    replans: int = 1
    citation_retries: int = 1
    """Extra answers that the work step may give after invalid citations."""


class Features(Strict):
    critic: bool = True
    citation_check: bool = True
    """Each citation must name a passage that a tool returned in this run, with an exact quote."""
    guardrails: bool = True
    session_memory: bool = True
    """Semantic memory: every agent gets LangMem tools for the session memory of facts
    (`Triple`s). A new session starts with a copy of the approved general facts in it."""
    session_upkeep: bool = True
    """After each run, LangMem's store manager corrects or removes the session facts that the
    run contradicts. One more model call for each run."""
    episodic_memory: bool = True
    """Each run is kept as an `Episode`. Approved general episodes are few-shot examples for
    every agent."""
    procedural_memory: bool = True
    """At close, LangMem's prompt optimizer proposes prompt changes. Prompts are code, so a
    person reviews each change as a code change (`capstone prompts diff`)."""
    reflexion: bool = True
    """When a session closes, propose changes to general memory (facts and episodes) and to the
    prompts. A person approves, edits, or rejects each memory change."""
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


class Pipeline(Strict):
    """The `pipeline` graph: fixed stages of team agents. The agents of one stage run at the same
    time, and each stage sees the reports of the earlier stages. Then one decider answers."""

    stages: list[list[str]] = []
    """For example `[["proposer"], ["threat_intel", "compliance"]]`."""


class Evidence(Strict):
    """How to find passages in tool results: the first matching key gives the ID and the text."""

    id_keys: list[str] = ["passage_id", "id"]
    text_keys: list[str] = ["text", "content"]


class Index(Strict):
    """The store's vector index, the same for session and general memory. The archive is
    never indexed. After a change of model, run `capstone memory reindex`."""

    embedding: str
    """An embedding model, called through `capstone.inference` like every other model."""
    dims: int
    fields: list[str] = ["content"]


class Memory(Strict):
    history_tokens: int = 8000
    """Short-term memory: the planner and the work step see the thread's `messages`, trimmed to
    the last this many tokens. 0: no history, so each run starts with only its request."""
    trim_tool_tokens: int = 30000
    """Short-term memory: clear older tool results above this many tokens."""
    summarize: bool = False
    """Short-term memory: LangMem's `SummarizationNode` replaces the older messages with a
    running summary, in place of only trimming them."""
    summary_tokens: int = 256
    """The longest summary, in tokens."""
    summarize_after_tokens: int = 0
    """Summarize only when the history is longer than this. 0: at `history_tokens`."""
    index: Index | None = None
    """None: no vector search. Search then returns the newest items."""
    seed_facts: int = 20
    """Copy at most this many approved general facts (newest first) into a new session."""
    facts_in_prompt: int = 10
    """Show each agent at most this many facts of its session memory. It can search for more."""
    examples: int = 3
    """Show each agent at most this many general episodes that match the request."""
    similar: int = 5
    """At close, give the store manager this many similar general items for each new one."""
    max_episodes: int = 200
    """Keep at most this many general episodes in each scope. The oldest go to the archive."""
    optimizer: Literal["prompt_memory", "metaprompt", "gradient"] = "prompt_memory"
    """The LangMem prompt optimizer that proposes prompt changes at close and in eval."""
    playbook: str = ""
    """A frozen playbook name. Empty: use the approved general memory as it is now."""
    tenants: bool = False
    """Keep the general memory and action records of each tenant apart. Shared items (no
    tenant) still apply to every tenant. Off: all memory is shared."""


class Settings(Strict):
    version: str
    graph: Literal["fixed", "single", "team", "pipeline"] = "team"
    """C0 fixed workflow, C1 single agent, C2 supervisor and specialists, or a fixed pipeline of
    specialists and a decider (`pipeline`)."""
    team: str = "capstone.team:TEAM"
    """The agents and prompts, as `module:NAME` of a `capstone.team.Team` in code."""
    database: str = "postgresql://capstone@localhost:1465/capstone"
    """The Postgres URL for checkpoints and the long-term store. Put no password here: libpq
    reads it from `PGPASSWORD` or the pgpass file."""
    models: Models
    inference: Inference = Inference()
    """Where each model runs: a deployed provider with an API key, or a local server."""
    budget: Budget = Budget()
    features: Features = Features()
    memory: Memory = Memory()
    evidence: Evidence = Evidence()
    tracing: Tracing = Tracing()
    servers: dict[str, dict[str, Any]] = {}
    """MCP connections, passed unchanged to `MultiServerMCPClient`. For example
    `{"transport": "stdio", "command": "python", "args": [...]}` in development, or
    `{"transport": "streamable_http", "url": "http://knowledge:8000/mcp"}` in Docker."""
    fixed: Fixed = Fixed()
    """The read tools that run once with the request. The `pipeline` graph uses them too."""
    pipeline: Pipeline = Pipeline()
    policies: list[str] = []
    """Policy rules as `module:function`. Each takes the state and returns violations."""
    action_tools: list[str] = []
    """Write tools that the action step may call after a person approves the exact payload."""
    read_tools: list[str] = []
    """Read-only tools of servers that do not send `readOnlyHint`. A tool with no hint that is
    not in this list is a write tool, and no agent gets it."""
    approval_argument: str = ""
    """If set, the action step sends the approved payload hash in this tool argument, so the
    write server can check it again."""

    @model_validator(mode="after")
    def database_is_postgres(self):
        if not self.database.startswith(("postgres://", "postgresql://")):
            raise ValueError("database must be a postgresql:// URL")
        return self

    @model_validator(mode="after")
    def pipeline_has_stages(self):
        if self.graph == "pipeline" and not any(self.pipeline.stages):
            raise ValueError("the pipeline graph needs pipeline.stages")
        return self

    @model_validator(mode="after")
    def read_and_action_tools_are_apart(self):
        if both := sorted(set(self.read_tools) & set(self.action_tools)):
            raise ValueError(f"tools in both read_tools and action_tools: {both}")
        return self


def load_settings(path: Path | str = "configs/base.json") -> Settings:
    return Settings.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))
