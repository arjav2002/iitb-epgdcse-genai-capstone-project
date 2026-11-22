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


## Citations

A citation is `{passage_id, quote}`. It is valid only if a tool returned that passage in this
run, and the quote is an exact part of the passage text (`capstone.citations`).

- The `work` step collects passages from all tool results, including the results of each specialist.
- After an invalid citation, `work` answers again one time with feedback (`CITATION_RETRIES` in `graph.py`).
- The `policy` step checks again and blocks the result if a citation is still invalid.
- For a server with other field names, add them to `ID_KEYS` and `TEXT_KEYS` in `citations.py`.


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

`GET /metrics` gives Prometheus metrics, with the same bearer token as the other routes.
`capstone.metrics` counts them from the log events: tokens, cost, and seconds for each model,
tool calls, blocks, invalid citations, reviews, actions, and runs. The labels never hold thread
IDs or user text. Runs are counted only by the CLI engine (`run_end`).


## Models

All model calls go through `capstone.inference`. Every model is a deployed model on OpenRouter.
No model runs on this machine.

- `chat_model(name)`: agents, judge, and guard.
- `embed(texts, model)` and `DeployedEmbeddings(model)`: embeddings (`/api/v1/embeddings`).
- `rerank(query, documents, model)`: relevance scores from 0 to 1 (`/api/v1/rerank`).

Each call logs one `model_usage` event: `kind`, `model`, `caller` (the graph path, for example
`researcher|model`), `thread_id`, tokens, `cost`, and `seconds`. The MCP servers import the same
module, so one log stream holds the token usage of all callers.



## Entry points

| Way to start | Command | Code |
|---|---|---|
| HTTP API and Studio | `langgraph dev` (development), `langgraph build` (image) | `langgraph.json` |
| CLI | `capstone <command>` | `pyproject.toml` `[project.scripts]` -> `capstone.cli:main` |


**The API is the LangGraph server.** `langgraph.json` sets these parts:
- `graphs`: `capstone.server:graph` builds the graph. The server supplies the checkpointer
  and the store. It loads the MCP tools only for a run.
- `http.app`: `capstone.api:app` adds only the routes that LangGraph does not have:
  `/lessons`, `/lessons/{key}/review`, `DELETE /lessons/{key}`, and `/playbooks/{name}/freeze`.
- `auth`: `capstone.auth:auth` checks `Authorization: Bearer <CAPSTONE_API_TOKEN>` on all routes.
  Without the token, every request is refused. Studio still works in `langgraph dev`.


The LangGraph server gives the run routes: threads, runs, streaming, and resume.
To answer a review, resume the thread with `Command(resume={"decision": ..., "payload_sha256": ...})`.


The CLI runs the graph in the same process:
`load_settings()` -> `runtime.open_engine()` -> `graph.build()` -> `Engine.stream()` or `Engine.run()`.

`open_engine()` opens the SQLite or Postgres checkpointer and store, and it loads the MCP tools.


## Run

Put `OPENROUTER_API_KEY` and `CAPSTONE_API_TOKEN` in `.env` (git-ignored) or in the environment.

```
uv sync
uv run langgraph dev             # API and Studio on port 2024
uv run capstone run "your request"
uv run capstone review <thread> approve --sha <payload_sha256> --reviewer you
uv run capstone resume <thread>
uv run capstone eval cases/ --split dev --min-pass-rate 0.8
uv run pytest -q
```


To build the server image, run `langgraph build -t capstone`. In production, the LangGraph
server needs Postgres, Redis, and a LangSmith API key or license key. See the LangGraph
self-hosting docs.