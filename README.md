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
budgets, and switches. All features are on.

- Add an MCP server: add a `[servers.<name>]` entry. It goes unchanged to `MultiServerMCPClient`.
- Give a tool to an agent: add its name to `[agents.<name>].tools`.
- Allow a write: add the tool to `action_tools`. Only the `act` step calls it, after approval.
- Tracing: set `[tracing].backend` to `langsmith` or `langfuse`.


## Logs

All code logs through `capstone.logs.get_logger(name)`. Each event is one JSON line on stderr,
with secrets removed. To send events somewhere else, call `capstone.logs.set_sink(...)`.
Set the level with `--log-level`.


## Entry points

| Way to start | Command | Code |
|---|---|---|
| CLI | `capstone <command>` | `pyproject.toml` `[project.scripts]` -> `capstone.cli:main` |
| HTTP API | `capstone serve` | `capstone.api:app` (FastAPI, SSE). The Docker image runs this. |
| LangGraph server and Studio | `langgraph dev` | `langgraph.json` -> `capstone.server:graph` |


The CLI and the API do these steps:
`load_settings()` -> `runtime.open_engine()` -> `graph.build()` -> `Engine.stream()` or `Engine.run()`.

`open_engine()` opens the SQLite or Postgres checkpointer and store, and it loads the MCP tools.


`langgraph dev` calls `capstone.server:graph`, which builds the same graph. The LangGraph server
supplies the checkpointer and the store. The server loads the MCP tools only for a run.


## Run

The model key is `OPENROUTER_API_KEY`. Put it in `.env` (git-ignored) or in the environment.

```
uv sync
uv run capstone run "your request"
uv run capstone review <thread> approve --sha <payload_sha256> --reviewer you
uv run capstone resume <thread>
uv run capstone eval cases/ --split dev --min-pass-rate 0.8
uv run capstone serve            # API; set CAPSTONE_API_TOKEN
uv run langgraph dev             # LangGraph server and Studio on port 2024
uv run pytest -q
```
