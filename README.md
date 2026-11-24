# Capstone engine

A use-case-neutral, multi-agent engine built on LangGraph and LangChain.
The graph shape, the agents, and the prompts are code. All other settings are in one JSON file.


The old CVE workflow is kept at the tag `cve-workflow-v1`.


## Graph

A run: `guard_input -> remember -> plan -> work -> critique -> policy -> guard_output -> review -> act -> episode`

A close (`{"close": true}`): `reflect`

- `work` is `fixed` (C0), `single` (C1), `team` (C2: supervisor, specialists as tools, typed hand-off),
  or `pipeline` (fixed stages of specialists, then a decider). Set it with `graph` in the JSON.
- `pipeline`: the `fixed.tools` run once with the request (retrieve). Then each stage of
  `pipeline.stages` runs. The agents of one stage run at the same time, and each stage sees the
  reports of the earlier stages. A failed agent gives an error report, and the others go on.
  Then the decider, with no tools, answers from the reports. An objection of the critic runs
  all stages again.
- `work` goes back to `plan` when a tool result contradicts the plan (bounded by `budget.replans`).
- `critique` sends the answer back to `work` while it has objections (bounded by `budget.revision_rounds`).
- `review` uses `interrupt()`. An approval is valid only for the exact payload hash. An edit needs a new approval.

Print the diagram with `capstone graph`.


## Policy

`policies` in the JSON lists code rules as `module:function`. The `policy` step runs each rule
as `rule(state, tools)`. A rule can be async, and `tools` has only the read tools.

- A rule returns violations, or a `Verdict` with violations and notes.
- A violation blocks the run. The reviewer sees each note with the action.
- `cve.json` uses `capstone.modules.cve_intelligence.policy:governance`. For a
  `create_assessment_draft` action, it finds the CVE of the finding and calls `check_policy`
  with the decision. `BLOCK` blocks the run. `NEEDS_EVIDENCE` blocks the run if the answer
  cites no evidence. `NEEDS_APPROVAL` is a note. If the check cannot run, the run is blocked.
- The decision must be `patch`, `mitigate`, `defer`, or `accept_risk`. The tool schema has the
  same list, so the agents see it.
- The rules are in `MCP/governance_rules.json`. Load them into `app.governance_rule` with a
  database user that can write: `DB_USER=... DB_PASS=... python MCP/seed_governance_rules.py`.
  The seed is safe to repeat. A rule that is removed from the file becomes inactive.
- A rule condition matches facts exactly: `option`, `in_kev`, `severity`, `ssvc_exploitation`,
  `internet_facing_any`, `environments`, `compliance_scopes`, and `max_criticality`. A list
  value matches any of its items. The facts are for the CVE across all of its findings.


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
- `configs/cve.json`: Riya's CVE team, with Mrunal's MCP servers on `127.0.0.1:8001` (cve), `8002` (inventory), `8003`
  (websearch), and `8004` (rag). `fetch_reference` caches vendor pages from the allowed sites as
  passages, and the proposer and `threat_intel` can call it.

- Add an MCP server: add an entry to `servers`. It goes unchanged to `MultiServerMCPClient`.
- Allow a write: add the tool to `action_tools`. The planner and the work step see these tools and their arguments, so they can propose one. Only the `act` step calls it, after approval.
- The server's MCP tool hints decide which tools an agent gets. An agent gets a tool that has
  `readOnlyHint`, or a tool that only adds data and is safe to repeat (`destructiveHint: false` and
  `idempotentHint: true`, for example the `fetch_reference` cache). Every other tool is a write tool.
- Tracing: set `tracing.backend` to `langsmith` or `langfuse`.


## Teams

Agents and prompts are code. `team` in the settings names a `capstone.team.Team` as `module:NAME`.
A team has the specialists and the prompts of the graph steps.

- `capstone.team:TEAM`: the neutral team (researcher, analyst, reviewer).
- `capstone.modules.cve_intelligence.team:TEAM`: Riya's team. It uses her `AGENT_CONTRACTS`
  and her `prompts/cve/*.txt` unchanged. Her decider prompt is added to the supervisor and to
  the pipeline decider, and her critic prompt is the critic step.
- `configs/cve.json` uses her fixed graph (`pipeline`): retrieve (`search_knowledge`), proposer,
  then threat_intel, infra_sre, business_owner, and compliance at the same time, then the
  decider. This is the baseline. To compare, set `graph` to `team` and run the same eval.

To add, remove, or change an agent, or to give it a tool, edit its team.


## Short-term memory

Each thread keeps a `messages` history in the state, the LangGraph way (`add_messages` and the
checkpointer). It holds each request, the work step's tool calls and replies, and each reviewed
action as a tool call and its reply.

- The planner and the work step see the history, trimmed to `memory.history_tokens`.
- A new request on the same thread can use what an earlier approved write returned, for example a draft ID.
- Set `memory.history_tokens` to `0` to turn the history off, for a memory-on vs memory-off comparison.
- A request that the input guardrail blocks is not kept.


## Long-term memory

Every agent has long-term memory, in two LangMem kinds (`capstone.memory`). The `Recall`
middleware puts it in each agent's system prompt before each model call.


| Kind | What it holds | How an agent uses it |
|---|---|---|
| Semantic | Facts, as `Triple`s (subject, predicate, object, context). No user profile. | The facts of its session memory are in its prompt. It has the LangMem tools to manage them. |
| Episodic | One `Episode` for each run (observation, thoughts, action, result). | General episodes that match the request are few-shot examples in its prompt. |


Every item has the same LangMem format, `{"kind": "Triple", "content": {...}}`, in one of
three places:


| Place | Namespace | Who writes it |
|---|---|---|
| Session | `("session", thread_id, kind)` | The agents and LangMem, with no approval. Only that thread uses it. |
| General | `("general", scope, kind)` | Only an approved request (see Reflexion). Every session uses it. |
| Archive | `("archive", scope, kind)` | The old version of each changed, removed, or capped general item. It is not indexed, and no agent or tool reads it. |


- `scope` is a tenant, or `_shared` for the items that every tenant uses.
- Times come from the store (`created_at`, `updated_at`), never from the model. Recall gives the
  newest items first.
- With `memory.index` set, the store has a vector index (`embedding`, `dims`, `fields`), and
  recall finds the nearest items. The same index is used for session and general memory. With
  `memory.index` set to `null`, recall finds the items that share the most words.
  `capstone memory reindex` embeds all items again after a model change.
- A frozen `memory.playbook` replaces the general items for a fixed eval run.
- Prompts are not memory. They are code. A proposed change is reviewed as a code change (see
  Reflexion).


## Session memory

A session is one thread. Every agent has the LangMem tools `manage_memory` and `search_memory`
for the session's own facts, `("session", thread_id, "semantic")`.


- The `remember` step runs once for each thread. It copies the newest general facts (at most
  `memory.seed_facts`) into the session.
- Each agent sees at most `memory.facts_in_prompt` facts in its prompt. It can search for more.
- The agents can add, change, and delete session facts. They cannot change the general facts.
- After each run, LangMem's `create_memory_store_manager` changes or removes the session facts
  that the run shows are no longer true (`features.session_upkeep`). It needs no approval.
- There is no user. Session memory belongs to the thread, and it is only for that session.
- With `memory.summarize`, LangMem's `SummarizationNode` gives the agents a summary of the
  older messages instead of the trimmed history.
- Set `features.session_memory` to `false` to turn it off.


The state keeps a `baseline` of the copied facts and their general `[scope, key]`, so the close
can see what the session changed.


## Episodes

The `episode` step ends each run that no guardrail blocked. LangMem's `create_memory_manager`
writes the run as one `Episode` in `("session", thread_id, "episodic")`.

- The input is the request and the outcome: plan, answer, action, critic objections, policy
  violations, replans, and the reviewer's decision and reason.
- If the step fails, the run is still done. Only its episode is lost.
- Each agent sees at most `memory.examples` general episodes that match the request.
- An episode is kept only when `features.reflexion` is on, because only a close uses it.
- Set `features.episodic_memory` to `false` to turn it off.


## Reflexion

When a session closes, the `reflect` step makes requests for the general-memory tools
(`manage_general_semantic`, `manage_general_episodic`). The `memory_review` step asks a person
to approve them, with the LangChain human-in-the-loop format.


- Facts: LangMem's `create_memory_store_manager` edits draft copies of similar general facts, in
  `("drafts", thread_id, kind)`. Its input is what the agents did to the session facts, and the
  new episodes. A new draft is a `create`, a changed draft is an `update`, and a removed draft
  is a `delete`. The drafts are then removed.
- Episodes: the same store manager compares the new episodes with similar general episodes
  (`memory.similar`). It adds, merges, or removes episodes. When an episode adds nothing new,
  there is no request. At most `memory.max_episodes` general episodes are kept in each scope.
  The oldest go to the archive.
- Prompts: LangMem's `create_multi_prompt_optimizer` (`memory.optimizer`) reads the session's
  new messages, with the new episodes as feedback. The changes go to `proposed_prompts` in the
  state. `capstone prompts diff <thread>` prints them as a diff, for a code review.
- Close a session with `capstone close <thread>`, `Engine.close()`, or the input `{"close": true}`.
- The interrupt value is a `HITLRequest`: `action_requests` (`name`, `args`, `description`) and
  `review_configs`. Resume the thread with a `HITLResponse`:
  `{"decisions": [{"type": "approve"} | {"type": "edit", "edited_action": {...}} | {"type": "reject"}]}`,
  one decision for each request. An edit can change only the content. A `delete` cannot be
  edited. An invalid reply writes nothing, and the step asks again.
- `capstone memory review --thread <id>` shows the requests. Add `--all approve`, `--all reject`,
  or `--decisions <file.json>` to answer.
- Only an approved or edited request is written, with LangMem's `manage_memory` tool. The old
  version goes to the archive first.
- A correction to a shared fact is a shared request, even from a tenant's session. A new item
  from a tenant's session is in the tenant's scope.
- A session with no new messages, episodes, or fact changes calls no model.
- All model steps run in `reflect`, and the writes run only in `memory_review`. If a model step
  fails, no request is made and the session stays open. Close it again to retry.
- `capstone eval` never closes a session, and it turns reflexion off, so held-out cases never
  become memory. General memory is still used. `--reflect` proposes prompt changes from failed
  dev cases only.
- Set `features.reflexion` to `false` to turn it off.


## Forget

- `capstone forget thread <id>` (or `Engine.forget_thread`) deletes the thread's checkpoints
  and its session memory.
- `capstone forget tenant <name>` (or `Engine.forget_tenant`) deletes the tenant's threads, its
  own general items and their archive, its playbook items, and its action records.
- Shared items stay. They are general knowledge, not about one case or tenant.


## Tenants

A tenant is one organization whose data must stay apart from other organizations.
Set `memory.tenants` to `true` to keep their memory apart.

- A run takes an optional `tenant`: `{"request": ..., "tenant": "org-a"}`, `capstone run --tenant`, or `tenant` in an eval case.
- General memory with no tenant is shared. A tenant sees the shared items and its own items only.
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

All model calls go through `capstone.inference`. The JSON `inference` section chooses where each
model runs. In `base.json` and `cve.json`, every model runs on OpenRouter, with
`OPENROUTER_API_KEY`.

- `inference.provider` is the provider for all models. `inference.models` maps a model ID to
  another provider.
- A provider has `kind`, `base_url`, and `api_key_env`. `kind: "openrouter"` uses the OpenRouter
  client. `kind: "openai"` is any OpenAI-compatible server. The `local` provider is an example
  for Ollama on this machine (`http://localhost:11434/v1`, no key). For rerank, the local server
  must have `/rerank` (for example vLLM or llama.cpp).
- An MCP server reads the `inference` section of the file in `CAPSTONE_CONFIG`. Without it,
  the server uses OpenRouter.

To run one model locally, add it to `inference.models`, for example
`"models": {"bge-m3": "local"}`.

- `chat_model(name)`: agents, judge, and guard.
- `embed(texts, model)` and `DeployedEmbeddings(model)`: embeddings (`/embeddings`).
- `rerank(query, documents, model)`: relevance scores from 0 to 1 (`/rerank`).

Each call logs one `model_usage` event: `kind`, `model`, `provider`, `caller` (the graph path,
for example `researcher|model`), `thread_id`, tokens, `cost`, and `seconds`. The provider is not
in chat events. The MCP servers import the same module, so one log stream holds the token
usage of all callers.



## Entry points

| Way to start | Command | Code |
|---|---|---|
| HTTP API and Studio | `langgraph dev` (development), `langgraph build` (image) | `langgraph.json` |
| CLI | `capstone <command>` | `pyproject.toml` `[project.scripts]` -> `capstone.cli:main` |


**The API is the LangGraph server.** `langgraph.json` sets these parts:
- `graphs`: `capstone.server:graph` builds the graph. The server supplies the checkpointer
  and the store. It loads the MCP tools only for a run.
- `http.app`: `capstone.api:app` adds only the routes that LangGraph does not have:
  `GET /memory/{kind}?tenant=&archived=`, `POST /playbooks/{name}/freeze`,
  `POST /threads/{id}/forget`, and `POST /tenants/{tenant}/forget`. `kind` is `semantic` or
  `episodic`. These forget routes delete the store items. Delete the threads with the LangGraph
  route `DELETE /threads/{id}`.
- `store.index`: the vector index of the server's store. `embed_texts` uses `memory.index` of
  the JSON settings. Keep `dims` the same in both files.
- `auth`: `capstone.auth:auth` checks `Authorization: Bearer <CAPSTONE_API_TOKEN>` on all routes.
  Without the token, every request is refused. Studio still works in `langgraph dev`.


The LangGraph server gives the run routes: threads, runs, streaming, and resume.
To answer an action review, resume the thread with `Command(resume={"decision": ..., "payload_sha256": ...})`.
To answer a memory review, resume it with `Command(resume={"decisions": [...]})`.


The CLI runs the graph in the same process:
`load_settings()` -> `runtime.open_engine()` -> `graph.build()` -> `Engine.stream()` or `Engine.run()`.

`open_engine()` opens the Postgres checkpointer and store, and it loads the MCP tools.


Each graph has its own file in `src/capstone/graphs/`: `c0.py` (`graph: fixed`), `c1.py`
(`graph: single`), and `c2.py` (`graph: team` and `graph: pipeline`). The code nodes that all
graphs share (guardrails, policy, review, act, memory) are in `src/capstone/graph.py`.


## Run

Put `OPENROUTER_API_KEY` and `CAPSTONE_API_TOKEN` in `.env` (git-ignored) or in the environment.


### Postgres

The engine and the tests use Postgres only. The default is the same server as Mrunal's CVE data
(`localhost:1465`), with separate databases:

- `capstone`: the checkpoints and the long-term store (`database` in the JSON).
- `capstone_test`: the tests. Each test makes its own schema and drops it after the test. Set
  `CAPSTONE_TEST_DATABASE` to use another URL.

Do not put a password in the JSON. libpq reads it from `PGPASSWORD` or from the pgpass file
(`%APPDATA%\postgresql\pgpass.conf` on Windows, `~/.pgpass` elsewhere). Do the setup once, as a
superuser:

```
CREATE ROLE capstone LOGIN PASSWORD '...';
CREATE DATABASE capstone OWNER capstone;
CREATE DATABASE capstone_test OWNER capstone;
-- in each of the two databases:
CREATE EXTENSION vector;
```

CI runs a `pgvector/pgvector` service for the tests.


### The CVE servers

`configs/cve.json` needs Mrunal's four MCP servers and his `cve_datastore` database on the same
Postgres. Start the servers from this checkout, in a second terminal:

```
uv run python scripts/start_servers.py
```

They listen on `127.0.0.1:8001` to `8004`, and they read `.env`. Set `DB_USER` and `DB_PASS` if
the database user is not `readonly`. Set `RAG_PRELOAD=0` to skip the embedding call at startup.
Load the governance rules once with `MCP/seed_governance_rules.py` (see Policy).


### Commands

```
uv sync                          # add --extra ingest for rag.py's PDF and HTML ingest
uv run langgraph dev             # API and Studio on port 2024
uv run capstone --config configs/cve.json run "your request"
uv run capstone review <thread> approve --sha <payload_sha256> --reviewer you
uv run capstone resume <thread>
uv run capstone close <thread>
uv run capstone memory review --thread <thread> --all approve
uv run capstone memory list --kind semantic --archived
uv run capstone prompts diff <thread>
uv run capstone forget thread <thread>
uv run capstone eval cases/ --split dev --min-pass-rate 0.8
uv run pytest -q
```


To build the server image, run `langgraph build -t capstone`. In production, the LangGraph
server needs Postgres, Redis, and a LangSmith API key or license key. See the LangGraph
self-hosting docs.