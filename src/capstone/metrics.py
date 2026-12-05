"""Prometheus metrics, counted from the log events.

Each metric comes from an event that the engine already logs, so the logs and the metrics
always agree. `capstone.logs` gives each event to `observe`. `GET /capstone/metrics` shows
the values.
Labels are only names from the config (models, agents, tools), never thread IDs or user text."""

from typing import Any

from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest

REGISTRY = CollectorRegistry()
SECONDS = (0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300)

RUN_SECONDS = Histogram(
    "capstone_run_seconds", "Run duration", ["status"], buckets=SECONDS, registry=REGISTRY
)
COST = Counter("capstone_model_cost_usd", "Model cost in USD", ["kind", "model"], registry=REGISTRY)
TOOL_CALLS = Counter(
    "capstone_tool_calls", "Tool calls", ["agent", "tool", "status"], registry=REGISTRY
)
BLOCKS = Counter("capstone_blocks", "Blocked results", ["stage"], registry=REGISTRY)
REVIEWS = Counter("capstone_reviews", "Human review decisions", ["decision"], registry=REGISTRY)


def label(value: Any) -> str:
    return str(value) if value not in (None, "") else "none"


def observe(event: str, f: dict[str, Any]) -> None:
    if event == "model_usage" and f.get("cost"):
        COST.labels(label(f.get("kind")), label(f.get("model"))).inc(float(f["cost"]))
    elif event == "tool_call":
        TOOL_CALLS.labels(label(f.get("agent")), label(f.get("tool")), label(f.get("status"))).inc()
    elif event == "guardrail_block":
        BLOCKS.labels(f"guardrail_{label(f.get('stage'))}").inc()
    elif event == "policy_block":
        BLOCKS.labels("policy").inc()
    elif event == "review":
        REVIEWS.labels(label(f.get("decision"))).inc()
    elif event == "run_end":
        status = "error" if f.get("error") else label(f.get("status"))
        if f.get("seconds") is not None:
            RUN_SECONDS.labels(status).observe(f["seconds"])


def render() -> bytes:
    return generate_latest(REGISTRY)
