# Governed Deliberation Engine

This is a **backend scaffold**, not a completed capstone.
The use case, data, domain policies, and evaluation labels are not selected.
There is no dashboard.


The default provider is a small mock for wiring tests.
It does not provide a business recommendation.
Without evidence and a configured policy pack, a decision cannot pass approval.


## Start

Install Docker with Compose. From the repository root, run:

```powershell
python scripts\start.py
```

This creates private local settings and starts Postgres with pgvector,
the API, and four MCP servers. No model API key is required for the mock.
API documentation is at `http://localhost:8000/docs`.


Use `CAPSTONE_API_TOKEN` from your local `.env` in the API authorization field.
Do not share or commit `.env`. This starter uses one local reviewer and tenant.
Production identity and multi-user authorization are not implemented.


For native development with Python 3.13 or later:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
python scripts\start.py --init-only
.\.venv\Scripts\capstone.exe graph
.\.venv\Scripts\capstone.exe smoke
```

For persistent native execution, set `CAPSTONE_DATABASE_URL`, run
`capstone migrate`, then `capstone serve`. Use a Postgres instance with pgvector.
`capstone serve --memory` is an explicit, temporary test mode.


## Change the graph

Edit `configs\default.toml`. Each node has a name, kind, and either a next node
or named routes. Restart the API after a change.
The runner builds LangGraph from this file.

```toml
[[graph.nodes]]
name = "extra_review"
kind = "agent"
role = "my_specialist"
next = "critic"

[agents.my_specialist]
task = "Review the supplied facts for the selected use case."
tools = ["knowledge.search"]
```

Point the preceding node at `extra_review`. Alternatively, add only the agent
section to include that role in the configurable `specialists` stage.
Use `capstone graph --format json` or `capstone graph` to inspect the graph.


Change `features.memory` to remove long-term memory.
Change `features.tools` to disable tool access. Each agent has a tool allowlist.
Keep persistent checkpoints for approval and resume.


For a new node behavior, pass a handler through `Workflow(node_handlers=...)`.
For a new tool, add its typed schema, handler, MCP endpoint, and role permission.


`ToolServices.register(name, spec, handler)` adds a typed tool without changing its dispatcher.
Unknown edges and approval-bypass graphs fail configuration validation.


Critic and policy removal is limited to `features.simulation = true`.
Simulation cannot record decisions. Live graphs must retain the governance gates.
An overlay can use `extends = "default.toml"` and change only selected settings.


## Models, files, and Postgres

To use live models, set `provider = "openai"`, `CAPSTONE_MODEL_KEY`, and each
agent's exact model ID. The default compatible endpoint is OpenRouter.
Role tasks, prompts, temperature, context limits, and budgets are versioned.


Configure local roots under `[files.roots]`. File reads require a root ID and
a relative path. The knowledge MCP server rejects paths outside those roots,
hidden paths, unsupported file types, and files above its size limit.


Use `POST /api/ingest` to parse and index an allowed file.
Passages retain source, date, version, tenant, and stable IDs.
No corpus is included or ingested automatically.


The records MCP accepts **named read queries**, not model-generated SQL.
Add reviewed queries under `[queries]`; each must bind `%(tenant_id)s`.
Reads run in bounded, read-only transactions. Use a restricted database account.
Set `CAPSTONE_RECORDS_DATABASE_URL` to use a separate domain database.


Postgres stores cases, audit events, decision records, and pgvector embeddings.
LangGraph uses its Postgres checkpointer and store.
Alembic owns the application schema; LangGraph manages its own schema migrations.


Retrieval has BM25, vector-score fusion, query decomposition, and reranking.
Hash embeddings and lexical reranking are test adapters, not assessed retrieval.
Install `.[retrieval]` and configure local embeddings and a cross-encoder,
or configure a compatible embedding API. Reingest after a model change.


## Request flow

```mermaid
flowchart TD
  API --> plan --> retrieve --> proposer --> specialists --> critic --> decider
  decider -->|revise, within limit| retrieve
  decider -->|continue| policy --> guardrails --> human
  human -->|exact approval| action --> decision_register
  human -->|reject| stop
  retrieve --> knowledge_MCP
  specialists --> records_MCP
  specialists --> policy_MCP
```

1. Create a case with a question, options, and optional specialist names.
2. Call its `run` endpoint. Inspect the plan, reviews, and authenticated SSE events.
3. Policy code and citation checks determine whether the payload is ready.
4. Review the exact payload and hash. Approve, edit, or reject with a reason.
5. Edits run validation again and need new approval.
6. Only the action node can write. The write MCP checks the hash, expiry, current approval, and policy again.


`resume` continues a saved checkpoint. Decision exports are Markdown.
The tiny `smoke` command uses two options and one in-memory passage.
`smoke --approve` explicitly approves only that isolated wiring test.


## Development and assessment

```powershell
.\.venv\Scripts\pytest.exe -q
.\.venv\Scripts\ruff.exe check src tests migrations scripts
```

CI also runs a Postgres restart/resume test.
`capstone evaluate` accepts external labeled JSONL and enforces a success threshold.
Labels are not passed to agents. This is a structural harness, not a quality report.


See `docs\coverage.md` for implemented parts and remaining instructor requirements.
Do not interpret mock results as evidence of agent quality or retrieval accuracy.
Real data, gold labels, experiments, and domain approval remain team work.
