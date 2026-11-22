"""Prometheus metrics, counted from the log events.

Each metric comes from an event that the engine already logs, so the logs and the metrics
always agree. `enable()` connects this module to the logger. `GET /metrics` shows the values.
Labels are only names from the config (models, agents, tools), never thread IDs or user text."""

from typing import Any

from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest

from capstone import logs

REGISTRY = CollectorRegistry()
SECONDS = (0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300)

RUNS = Counter("capstone_runs", "Finished runs", ["status"], registry=REGISTRY)
RUN_SECONDS = Histogram(
    "capstone_run_seconds", "Run duration", ["status"], buckets=SECONDS, registry=REGISTRY
)
TOKENS = Counter(
    "capstone_model_tokens",
    "Model tokens",
    ["kind", "model", "caller", "direction"],
    registry=REGISTRY,
)
COST = Counter("capstone_model_cost_usd", "Model cost in USD", ["kind", "model"], registry=REGISTRY)
MODEL_SECONDS = Histogram(
    "capstone_model_seconds",
    "Model call duration",
    ["kind", "model"],
    buckets=SECONDS,
    registry=REGISTRY,
)
MODEL_ERRORS = Counter(
    "capstone_model_errors", "Failed model calls", ["kind", "model"], registry=REGISTRY
)
TOOL_CALLS = Counter(
    "capstone_tool_calls", "Tool calls", ["agent", "tool", "status"], registry=REGISTRY
)
TOOL_SECONDS = Histogram(
    "capstone_tool_seconds", "Tool call duration", ["tool"], buckets=SECONDS, registry=REGISTRY
)
TOOL_DENIED = Counter(
    "capstone_tool_denied",
    "Tool calls refused by the allowlist",
    ["agent", "tool"],
    registry=REGISTRY,
)
BLOCKS = Counter("capstone_blocks", "Blocked results", ["stage"], registry=REGISTRY)
CITATIONS_INVALID = Counter(
    "capstone_citations_invalid", "Answers sent back for invalid citations", registry=REGISTRY
)
REVIEWS = Counter("capstone_reviews", "Human review decisions", ["decision"], registry=REGISTRY)
ACTIONS = Counter("capstone_actions", "Approved writes", ["tool"], registry=REGISTRY)
AUTH_FAILURES = Counter("capstone_auth_failures", "Refused API requests", registry=REGISTRY)


def label(value: Any) -> str:
    return str(value) if value not in (None, "") else "none"


def observe(event: str, f: dict[str, Any]) -> None:
    if event == "model_usage":
        kind, model = label(f.get("kind")), label(f.get("model"))
        for direction in ("input", "output"):
            TOKENS.labels(kind, model, label(f.get("caller")), direction).inc(
                f.get(f"{direction}_tokens") or 0
            )
        if f.get("cost"):
            COST.labels(kind, model).inc(float(f["cost"]))
        if f.get("seconds") is not None:
            MODEL_SECONDS.labels(kind, model).observe(f["seconds"])
    elif event == "model_error":
        MODEL_ERRORS.labels(label(f.get("kind")), label(f.get("model"))).inc()
    elif event == "tool_call":
        TOOL_CALLS.labels(label(f.get("agent")), label(f.get("tool")), label(f.get("status"))).inc()
        if f.get("seconds") is not None:
            TOOL_SECONDS.labels(label(f.get("tool"))).observe(f["seconds"])
    elif event == "tool_denied":
        TOOL_DENIED.labels(label(f.get("agent")), label(f.get("tool"))).inc()
    elif event == "guardrail_block":
        BLOCKS.labels(f"guardrail_{label(f.get('stage'))}").inc()
    elif event == "policy_block":
        BLOCKS.labels("policy").inc()
    elif event == "action_blocked":
        BLOCKS.labels("action").inc()
    elif event == "citation_invalid":
        CITATIONS_INVALID.inc()
    elif event == "review":
        REVIEWS.labels(label(f.get("decision"))).inc()
    elif event == "action_done":
        ACTIONS.labels(label(f.get("tool"))).inc()
    elif event == "run_end":
        status = "error" if f.get("error") else label(f.get("status"))
        RUNS.labels(status).inc()
        if f.get("seconds") is not None:
            RUN_SECONDS.labels(status).observe(f["seconds"])
    elif event == "auth_failed":
        AUTH_FAILURES.inc()


def enable() -> None:
    """Count log events as metrics. Safe to call more than once."""
    logs.listen(observe)


def render() -> bytes:
    return generate_latest(REGISTRY)
