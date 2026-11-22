# Capstone engine

A use-case-neutral, multi-agent engine built on LangGraph and LangChain.
The graph shape, the agents, and the prompts are code. All other settings are in one JSON file.


The old CVE workflow is kept at the tag `cve-workflow-v1`.


## Graph

A run: `guard_input -> remember -> plan -> work -> critique -> policy -> guard_output -> review -> act -> finish`

A close (`{"close": true}`): `reflect`

- `work` is `fixed` (C0), `single` (C1), or `team` (C2: supervisor, specialists as tools, typed hand-off).
- `work` goes back to `plan` when a tool result contradicts the plan (bounded by `budget.replans`).
- `critique` sends the answer back to `work` while it has objections (bounded by `budget.revision_rounds`).
- `review` uses `interrupt()`. An approval is valid only for the exact payload hash. An edit needs a new approval.

Print the diagram with `capstone graph`.


## Citations

A citation is `{passage_id, quote}`. It is valid only if a tool returned that passage in this
run, and the quote is an exact part of the passage text (`capstone.citations`).

- The `work` step collects passages from all tool results, including the results of each specialist.
- After an invalid citation, `work` answers again with feedback (`budget.citation_retries` times).
- The `policy` step checks again and blocks the result if a citation is still invalid.
- For a server with other field names, add them to `evidence.id_keys` and `evidence.text_keys`.
- To switch the check off, set `features.citation_check` to `false`.


## Config

Settings are JSON (`capstone.settings`). Unknown keys fail. All features are on.

- `configs/base.json`: the use-case-neutral team, with no MCP servers.
- `configs/cve.json`: Riya's CVE team, with Mrunal's MCP servers on `127.0.0.1:8001`, `8002`, and `8004`.

- Add an MCP server: add an entry to `servers`. It goes unchanged to `MultiServerMCPClient`.
- Allow a write: add the tool to `action_tools`. The planner and the work step see these tools and their arguments, so they can propose one. Only the `act` step calls it, after approval.
- An agent gets only read tools. A tool is a read tool if its server sends `readOnlyHint`, or if
  it is in `read_tools` and its server sends no hint. Mrunal's servers send no hints, so `cve.json` lists them.
- Tracing: set `tracing.backend` to `langsmith` or `langfuse`.


## Teams

Agents and prompts are code. `team` in the settings names a `capstone.team.Team` as `module:NAME`.
A team has the specialists and the prompts of the graph steps.

- `capstone.team:TEAM`: the neutral team (researcher, analyst, reviewer).
- `capstone.modules.cve_intelligence.team:TEAM`: Riya's team. It uses her `AGENT_CONTRACTS`
  and her `prompts/cve/*.txt` unchanged. Her decider prompt is added to the supervisor, and
  her critic prompt is the critic step.

To add, remove, or change an agent, or to give it a tool, edit its team.


## Short-term memory

Each thread keeps a `messages` history in the state, the LangGraph way (`add_messages` and the
checkpointer). It holds each request, the work step's tool calls and replies, and each reviewed
action as a tool call and its reply.

- The planner and the work step see the history, trimmed to `memory.history_tokens`.
- A new request on the same thread can use what an earlier approved write returned, for example a draft ID.
- Set `memory.history_tokens` to `0` to turn the history off, for a memory-on vs memory-off comparison.
- A request that the input guardrail blocks is not kept.


## Session memory

A session is one thread. Every agent has the LangMem tools `manage_memory` and `search_memory`
for the session's own namespace, `("memories", user_id, thread_id)`.


- The `remember` step runs once for each thread. It copies the newest approved general lessons
  (at most `memory.seed_lessons`, or the frozen `memory.playbook`) into the session namespace.
- The agents can search, add, change, and delete session memories. They cannot change the
  general lessons.
- `user_id` comes from `config["configurable"]`, as LangMem needs. `capstone run --user` sets it.
  A thread keeps the user of its first request. With no user, it is `anonymous`.
- Set `features.session_memory` to `false` to turn it off.


A LangMem update writes the value again as only `{"content": ...}`. So the state keeps a
`baseline` of the copied keys and their general lesson IDs, and the copies have UUID keys,
because the tools accept only a UUID as a memory ID.


## Reflexion

When a session closes, the `reflect` step looks at the outcome of each run (the reviewer's
decision and reason, the critic's objections, the policy blocks, the replans) and at what the
agents did to the session memory. It proposes general lessons that will help every later session.


- Close a session with `capstone close <thread>`, `Engine.close()`, or the input `{"close": true}` on the thread.
- A new memory can become a new general lesson.
- A changed copy can become a correction (`replaces`). A deleted copy can become a retirement (`retires`).
- Each proposal is `pending` until a person approves it (`/lessons/{key}/review` or `capstone lessons review`).
  The approval of a correction or a retirement marks the old lesson `superseded` or `retired`.
  An approved retirement gets the status `applied`, so it is never used as a lesson.
- A correction to a shared lesson is a shared proposal, even from a tenant's session. A proposal
  can take a lesson out of use only if both have the same tenant scope.
- A session with no outcomes and no memory changes calls no model.
- If the step fails, the session stays open. Close it again to retry.
- A run that a guardrail blocked leaves no outcome.
- `capstone eval` never closes a session and turns this step off, so held-out cases never become lessons. `--reflect` makes lessons from failed dev cases only.
- Set `features.reflexion` to `false` to turn it off.


## Tenants

A tenant is one organization whose data must stay apart from other organizations.
Set `memory.tenants` to `true` to keep their memory apart.

- A run takes an optional `tenant`: `{"request": ..., "tenant": "org-a"}`, `capstone run --tenant`, or `tenant` in an eval case.
- A lesson with no tenant is shared. A tenant sees the shared lessons and its own lessons only.
- Action records are kept for each tenant.
- A session keeps the tenant of its first request. A request for another tenant on the same thread is blocked.
- The tenant is trusted operator input. It is not bound to the API token.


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
uv run capstone --config configs/cve.json run "your request"
uv run capstone review <thread> approve --sha <payload_sha256> --reviewer you
uv run capstone resume <thread>
uv run capstone eval cases/ --split dev --min-pass-rate 0.8
uv run pytest -q
```


To build the server image, run `langgraph build -t capstone`. In production, the LangGraph
server needs Postgres, Redis, and a LangSmith API key or license key. See the LangGraph
self-hosting docs.