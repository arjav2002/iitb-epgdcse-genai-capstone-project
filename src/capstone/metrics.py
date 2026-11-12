"""Prometheus metrics for the API, the hooks, and the alert rules."""

from prometheus_client import Counter, Histogram

RUNS = Counter("capstone_runs_total", "Graph runs by final status.", ["status"])
RUN_SECONDS = Histogram("capstone_run_seconds", "Time of one graph run or resume.")
TOOL_CALLS = Counter(
    "capstone_tool_calls_total", "Tool calls by tool and result.", ["tool", "result"]
)
TOKENS = Counter("capstone_tokens_total", "Model tokens by model and kind.", ["model", "kind"])
GUARDRAIL_BLOCKS = Counter(
    "capstone_guardrail_blocks_total", "Requests or outputs blocked.", ["stage"]
)
