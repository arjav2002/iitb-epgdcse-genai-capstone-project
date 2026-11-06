import os
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import Field, JsonValue, model_validator

from capstone.schemas import StrictModel


class Features(StrictModel):
    tools: bool = True
    memory: bool = True
    critic: bool = True
    policy: bool = True
    simulation: bool = False


class AgentConfig(StrictModel):
    model: str = "openai/gpt-4.1-mini"
    tools: list[str] = Field(default_factory=list)
    prompt: str = str(Path("prompts") / "agent.txt")
    task: str
    temperature: float = Field(default=0, ge=0, le=2)


class GraphNode(StrictModel):
    name: str
    kind: str
    role: str | None = None
    next: str | None = None
    routes: dict[str, str] = Field(default_factory=dict)


class GraphConfig(StrictModel):
    start: str = "plan"
    nodes: list[GraphNode]


class Rule(StrictModel):
    id: str
    path: str
    op: Literal["eq", "ne", "lt", "lte", "gt", "gte", "in"]
    expected: JsonValue


class FileConfig(StrictModel):
    roots: dict[str, str] = Field(default_factory=dict)
    extensions: list[str] = [".txt", ".md", ".pdf", ".docx", ".json", ".csv"]
    max_bytes: int = Field(default=2_000_000, ge=1, le=20_000_000)


class RetrievalConfig(StrictModel):
    embeddings: Literal["hash", "openai", "local"] = "hash"
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    reranker: Literal["lexical", "cross_encoder"] = "lexical"
    reranker_model: str = "cross-encoder/ms-marco-MiniLM-L-6-v2"
    limit: int = Field(default=5, ge=1, le=20)
    corpus_limit: int = Field(default=500, ge=1, le=5000)


class Settings(StrictModel):
    features: Features = Field(default_factory=Features)
    agents: dict[str, AgentConfig]
    graph: GraphConfig
    files: FileConfig = Field(default_factory=FileConfig)
    retrieval: RetrievalConfig = Field(default_factory=RetrievalConfig)
    rules: list[Rule] = Field(default_factory=list)
    queries: dict[str, str] = Field(default_factory=dict)
    provider: Literal["mock", "openai"] = "mock"
    transport: Literal["stdio", "http", "inprocess"] = "stdio"
    max_rounds: int = Field(default=2, ge=0, le=5)
    tool_budget: int = Field(default=24, ge=1, le=100)
    agent_turns: int = Field(default=3, ge=1, le=10)
    context_chars: int = Field(default=24_000, ge=2000, le=100_000)
    request_timeout: float = Field(default=30, gt=0, le=120)
    memory_days: int = Field(default=90, ge=1, le=3650)

    @model_validator(mode="after")
    def validate_graph(self):
        nodes = {node.name: node for node in self.graph.nodes}
        if len(nodes) != len(self.graph.nodes) or self.graph.start not in nodes:
            raise ValueError("Graph node names must be unique and include the start node.")
        for node in nodes.values():
            if bool(node.next) == bool(node.routes):
                raise ValueError(f"{node.name} needs either next or routes.")
            for target in [node.next] if node.next else list(node.routes.values()):
                if target != "__end__" and target not in nodes:
                    raise ValueError(f"Unknown graph target: {target}")
            if node.kind == "agent" and node.role not in self.agents:
                raise ValueError(f"Unknown agent role: {node.role}")
        if not self.features.simulation:
            if not self.features.critic or not self.features.policy:
                raise ValueError("Critic and policy can be disabled only in no-write simulation.")
            required = {"proposer", "critic", "decider", "policy", "guardrails", "human", "action"}
            for kind in required:
                matching = [
                    node.name
                    for node in nodes.values()
                    if node.kind == kind or (node.kind == "agent" and node.role == kind)
                ]
                if len(matching) != 1:
                    raise ValueError(f"A live graph needs exactly one {kind} node.")
            action = next(node.name for node in nodes.values() if node.kind == "action")
            for gate in ["proposer", "critic", "decider", "policy", "guardrails", "human"]:
                gate_name = next(
                    node.name
                    for node in nodes.values()
                    if node.kind == gate or (node.kind == "agent" and node.role == gate)
                )
                pending, visited = [self.graph.start], set()
                while pending:
                    name = pending.pop()
                    if name in visited or name in {gate_name, "__end__"}:
                        continue
                    if name == action:
                        raise ValueError(f"Graph bypasses mandatory gate: {gate}")
                    visited.add(name)
                    node = nodes[name]
                    pending.extend([node.next] if node.next else node.routes.values())
        for query in self.queries.values():
            if ";" in query or "%(tenant_id)s" not in query:
                raise ValueError("Approved queries need tenant_id and must be single statements.")
            if not query.lstrip().lower().startswith(("select ", "with ")):
                raise ValueError("Only approved read queries are supported.")
        return self


def load_settings(path: str | Path | None = None) -> Settings:
    config_path = Path(path or os.environ.get("CAPSTONE_CONFIG", Path("configs") / "default.toml"))
    return Settings.model_validate(_read_config(config_path, set()))


def _merge(base: dict, overlay: dict) -> dict:
    result = dict(base)
    for key, value in overlay.items():
        result[key] = (
            _merge(result[key], value)
            if key in result and isinstance(result[key], dict) and isinstance(value, dict)
            else value
        )
    return result


def _read_config(path: Path, visited: set[Path]) -> dict:
    path = path.resolve()
    if path in visited:
        raise ValueError("Configuration includes a cycle.")
    visited.add(path)
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    parent = data.pop("extends", None)
    return _merge(_read_config(path.parent / parent, visited), data) if parent else data


def require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} is required. Run python scripts/start.py or set it explicitly.")
    return value
