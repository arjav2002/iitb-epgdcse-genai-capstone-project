"""Settings come from one versioned JSON file: model IDs, MCP servers, budgets, and switches.

Workflows are code (`capstone.workflow`): their agents, prompts, and graph. `workflow` names
the workflow to use.
Unknown keys fail, so a typing error in the file is not ignored."""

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
    judge_retries: int = 4
    """Retries of a failed judge call (for example a rate limit), with exponential backoff."""
    guard: str = ""
    """A safety classifier, for example Llama Guard. Empty: no classifier."""
    memory: str = ""
    """The model that writes memory: session upkeep, episodes, and the reflexion at session
    close. Empty: `default`."""
    max_tokens: int = 16000
    timeout: int = 90
    """Seconds for one model request."""
    max_retries: int = 2
    """HTTP retries of a failed model request (the client default). 0: one request only."""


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
    params: dict[str, dict[str, Any]] = {}
    """Model ID -> request parameters that the model needs, for example the sampling that its
    model card recommends (`temperature`, `top_p`, `top_k`, `min_p`)."""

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
    tool_reply_chars: int = 2000
    """The longest tool reply that the model can see. A longer reply goes back to the model as
    an error (`tool_reply_too_large`), so it asks for a smaller page or part."""
    output_retries: int = 3
    """Answers that do not fit the output schema before the agent run stops."""
    run_tokens: int = 50000
    """Model tokens (input and output) in one agent run. When it has room for only the answer
    and one retry, the model can only answer. A call that would go over it does not run, and
    the agent run stops. A CVE fact lookup takes about 9k tokens, and a citation retry 4k."""
    revision_rounds: int = 2
    replans: int = 1


class Features(Strict):
    critic: bool = True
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
    """Code rules that can block a result. With the gate off, the `act` node never writes."""


class Guardrails(Strict):
    """The input guardrails. `features.guardrails` turns all of them on or off."""

    mask: list[Literal["email", "credit_card", "ip", "mac_address", "url"]] = [
        "email",
        "credit_card",
    ]
    """Identifiers to mask in the request before any model or trace sees it. The detectors are
    LangChain's (`langchain.agents.middleware.pii`)."""
    scope: str = ""
    """The requests that are in scope, in words. A model call checks each request against it,
    and blocks the request if it is out of scope. Empty: no scope check."""


class Tracing(Strict):
    backend: Literal["none", "langsmith"] = "none"
    project: str = "capstone"
    """The LangSmith project."""


class Evidence(Strict):
    """How to find passages in tool results: the first matching key gives the ID and the text."""

    id_keys: list[str] = ["passage_id", "id"]
    text_keys: list[str] = ["text", "content"]
    action_needs_citation: bool = True
    """An answer that proposes an action must cite at least one passage, or the policy blocks it
    (`action_without_citations`). A person must not approve a write that has no evidence."""
    answer_needs_citation: bool = True
    """An answer with no action must also cite at least one passage, or the policy blocks it
    (`answer_without_citations`). An answer with no evidence is not grounded."""


class Index(Strict):
    """The store's vector index, the same for session and general memory. The archive is
    never indexed. After a change of model, run `capstone memory reindex`."""

    embedding: str
    """An embedding model, called through `capstone.inference` like every other model."""
    dims: int
    fields: list[str] = ["content"]


class Memory(Strict):
    history_tokens: int = 8000
    """Short-term memory: the planner and the `work` node see the thread's `messages`, trimmed to
    the last this many tokens. 0: no history, so each run starts with only its request."""
    trim_tool_tokens: int = 30000
    """Short-term memory: clear older tool results above this many tokens."""
    summarize: bool = False
    """Short-term memory: LangMem's `SummarizationNode` replaces the older messages with a
    running summary, in place of only trimming them. LangMem's defaults set the summary size."""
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
    """Keep at most this many general episodes. The oldest go to the archive."""
    optimizer: Literal["prompt_memory", "metaprompt", "gradient"] = "prompt_memory"
    """The LangMem prompt optimizer that proposes prompt changes at close and in eval."""
    playbook: str = ""
    """A frozen playbook name. Empty: use the approved general memory as it is now."""


class Settings(Strict):
    version: str
    workflow: str = "capstone.workflows:Supervisor"
    """The workflow, as `module:Class` of a `capstone.workflow.Workflow` in code: C0
    `FixedPath`, C1 `SingleAgent`, or C2 `Supervisor`."""
    database: str = "postgresql://capstone@localhost:1465/capstone"
    """The Postgres URL for checkpoints and the long-term store. Put no password here: libpq
    reads it from `PGPASSWORD` or the pgpass file."""
    checkpoint_log: str = ""
    """A folder. If set, each checkpoint is also appended, as it is saved, to
    `<folder>/<thread_id>.jsonl` (`capstone.checkpoint_log`). Empty: Postgres only."""
    models: Models
    inference: Inference = Inference()
    """Where each model runs: a deployed provider with an API key, or a local server."""
    budget: Budget = Budget()
    features: Features = Features()
    guardrails: Guardrails = Guardrails()
    memory: Memory = Memory()
    evidence: Evidence = Evidence()
    tracing: Tracing = Tracing()
    servers: dict[str, dict[str, Any]] = {}
    """MCP connections, passed unchanged to `MultiServerMCPClient`. For example
    `{"transport": "stdio", "command": "python", "args": [...]}` in development, or
    `{"transport": "streamable_http", "url": "http://knowledge:8000/mcp"}` in Docker."""
    policies: list[str] = []
    """Policy rules as `module:function`. Each takes the state and returns violations."""
    action_tools: list[str] = []
    """Write tools that the `act` node may call after a person approves the exact payload."""
    approval_argument: str = ""
    """If set, the `act` node sends the approved payload hash in this tool argument, so the
    write server can check it again."""
    reviewer_argument: str = ""
    """If set, the `act` node sends the reviewer of the approval in this argument of an action
    tool that has it, in place of what the model wrote. An approval with no reviewer is blocked."""
    server_env: dict[str, str] = {}
    """Settings of the MCP servers (`MCP/*.py`), for example `DB_HOST` or `RAG_RERANK_MODEL`.
    `scripts/start_servers.py --config` sets them for the servers. Keep secrets in `.env`."""

    @model_validator(mode="after")
    def _no_secrets_in_server_env(self) -> "Settings":
        secret = [k for k in self.server_env if any(w in k.upper() for w in SECRET_WORDS)]
        if secret:
            raise ValueError(f"put these in .env, not in server_env: {secret}")
        return self


SECRET_WORDS = ("KEY", "PASS", "TOKEN", "SECRET", "DSN")


def load_settings(path: Path | str = "configs/cve.json") -> Settings:
    return Settings.model_validate(read_config(Path(path)))


def read_config(path: Path, seen: tuple[Path, ...] = ()) -> dict:
    """The JSON of a config file. `"extends": "<file>"` (relative to this file) starts from that
    config: objects merge key by key, and every other value replaces the base value."""
    path = path.resolve()
    if path in seen:
        raise ValueError(f"config extends itself: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    base = data.pop("extends", None)
    if base is None:
        return data
    return merge(read_config(path.parent / base, (*seen, path)), data)


def merge(base: dict, changes: dict) -> dict:
    out = dict(base)
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merge(out[key], value)
        else:
            out[key] = value
    return out
