# Capstone engine

A use-case-neutral, multi-agent engine built on LangGraph and LangChain.
You change agents, tools, MCP servers, memory, and switches in one config file.


The old CVE workflow is kept at the tag `cve-workflow-v1`.


## Graph

`guard_input -> plan -> work -> critique -> policy -> guard_output -> review -> act`

- `work` is `fixed` (C0), `single` (C1), or `team` (C2: supervisor, specialists as tools, typed hand-off).
- `work` goes back to `plan` when a tool result contradicts the plan (bounded by `budget.replans`).
- `critique` sends the answer back to `work` while it has objections (bounded by `budget.revision_rounds`).
- `review` uses `interrupt()`. An approval is valid only for the exact payload hash. An edit needs a new approval.

Print the diagram with `capstone graph`.


## Config

There is one config file, `configs/base.toml`. It holds prompts, model IDs, agents, MCP servers,
budgets, switches, and the experiments.


An experiment (E1 to E4) is a named table under `[experiments]` that overrides some values.
Select one with `--experiment`, for example `capstone --experiment e1-c0 eval cases/`.

- Add an MCP server: add a `[servers.<name>]` entry. It goes unchanged to `MultiServerMCPClient`.
- Give a tool to an agent: add its name to `[agents.<name>].tools`.
- Allow a write: add the tool to `action_tools`. Only the `act` step calls it, after approval.
- Tracing: set `[tracing].backend` to `langsmith` or `langfuse`.


## Logs

All code logs through `capstone.logs.get_logger(name)`. Each event is one JSON line on stderr,
with secrets removed. To send events somewhere else, call `capstone.logs.set_sink(...)`.
Set the level with `--log-level`.


## Run

```
uv sync
set OPENROUTER_API_KEY=...
uv run capstone run "your request"
uv run capstone review <thread> approve --sha <payload_sha256> --reviewer you
uv run capstone resume <thread>
uv run capstone eval cases/ --split dev --min-pass-rate 0.8
uv run capstone serve            # API; set CAPSTONE_API_TOKEN
uv run pytest -q
```
