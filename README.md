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


For native development, use uv 0.13.7. The project selects Python 3.13 in
`.python-version` and supports Python 3.13 or later.

```powershell
python -m pip install --index-url https://pypi.org/simple uv==0.13.7
python -m uv sync --locked
python -m uv run --locked python scripts\start.py --init-only
python -m uv run --locked capstone graph
python -m uv run --locked capstone smoke
```

The pip command installs only uv. Use uv for all project dependencies.
`uv sync --locked` creates `.venv` and installs the runtime and development
dependencies from `uv.lock`. It fails if the lockfile needs an update.


For persistent native execution, set `CAPSTONE_DATABASE_URL`, run
`python -m uv run --locked capstone migrate`, then
`python -m uv run --locked capstone serve`. Use a Postgres instance with pgvector.
`python -m uv run --locked capstone serve --memory` is an explicit, temporary test mode.


## Structure

The backend uses shared `core` code and feature modules.
See [Backend modules](docs/modules.md) for the layout and module boundaries.


## Change the graph

Edit `configs\default.toml`. Each node has a name, kind, and either a next node
or named routes. Restart the API after a change.
The runner builds LangGraph from this file.


The engine has no built-in agent identities. Names, tasks, models, tool lists,
group membership, selection, and output contracts are configuration.
The sample names are examples, not reserved names.

```toml
[[graph.nodes]]
name = "extra_review"
kind = "agent"
agent = "my_specialist"
next = "critic"

[agents.my_specialist]
task = "Review the supplied facts for the selected use case."
tools = ["knowledge.search"]
contract = "default"
```

Point the preceding node at `extra_review`. For a group, list its member IDs
in the `agents` array of a node with `kind = "agents"`.
Use `capstone graph --format json` or `capstone graph` to inspect the graph.


Change `features.memory` to remove long-term memory.
Change `features.tools` to disable tool access. Each agent has a tool allowlist.
Keep persistent checkpoints for approval and resume.


For a new node behavior, pass a handler through `Workflow(node_handlers=...)`.
For a new tool, add its typed schema, handler, MCP endpoint, and role permission.


`ToolServices.register(name, spec, handler)` adds a typed tool without changing its dispatcher.
Unknown edges and approval-bypass graphs fail configuration validation.


Output-contract and policy checks can be disabled only with `features.simulation = true`.
Simulation cannot record decisions. Live graphs must retain the governance gates.
An overlay can use `extends = "default.toml"` and change only selected settings.


Use `kind = "agent"` for one configured agent and `kind = "rank"` for an
agent whose result becomes the ranked decision. Neither reserves an agent name.
`graph.required_contracts` declares the required hand-offs for this configuration.


Each output contract contains prompt instructions and validator names.
The runner validates the contract, gives bounded correction feedback, and stops
if it is still invalid. Permissions do not depend on an agent's name.


## Models, files, and Postgres

To use live models, set `provider = "openai"`, `CAPSTONE_MODEL_KEY`, and each
agent's exact model ID. The default compatible endpoint is OpenRouter.
Role tasks, prompts, temperature, context limits, and budgets are versioned.


### Live OpenRouter sample

Keep `CAPSTONE_MODEL_KEY` only in local `.env`. The file is ignored by Git.
Do not put a key in TOML, a command argument, a report, or a commit.
Adding a key does not change the default mock provider.

```powershell
python -m uv run --locked capstone --config configs\openrouter-smoke.toml smoke --approve --report artifacts\openrouter-smoke.json
```

This runs the configured graph with live models: proposer, three specialists,
critic, and decider. It checks policy, pauses at the human gate, and records
only the in-memory wiring test when `--approve` is present.


The profile pins `nvidia/nemotron-3.5-lightning:free`. Use `--model <model-id>` to select one exact
model for every role in this sample. Free-model availability and limits can change.
The report lists roles, model request IDs, completed nodes, and the record hash.


The sample retains one small passage and two options. It uses no real dataset
and does not write to Postgres or live infrastructure. The normal application
still uses Postgres for persistence.


JSON-object mode is available for compatible models that do not support
JSON Schema. Both modes validate the returned `AgentTurn` with Pydantic.
The default application keeps JSON Schema mode.
The sample disables reasoning so the response budget is available for validated JSON.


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
Run `python -m uv sync --locked --extra retrieval` and configure local embeddings and a cross-encoder,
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

1. Create a case with a question, options, and optional selectable agent IDs.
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
python -m uv run --locked pytest -q
python -m uv run --locked ruff check src tests migrations scripts
```

### Dependencies

Use the public PyPI index configured in `pyproject.toml`.
Keep `pyproject.toml` and `uv.lock` together in each dependency change.

```powershell
python -m uv add PACKAGE
python -m uv add --dev PACKAGE
python -m uv remove PACKAGE
python -m uv remove --dev PACKAGE
python -m uv lock
python -m uv sync --locked
```

Replace `PACKAGE` with the package name or a quoted version constraint.
`uv add` and `uv remove` update the manifest, lockfile, and local environment.
`uv lock` updates the lockfile after a direct manifest edit.


CI uses the same lockfile for all existing checks.
Docker installs only runtime dependencies with
`uv sync --locked --no-dev --no-editable` and keeps the `capstone serve` entrypoint.


CI also runs a Postgres restart/resume test.
`capstone evaluate` accepts external labeled JSONL and enforces a success threshold.
Labels are not passed to agents. This is a structural harness, not a quality report.


See `docs\coverage.md` for implemented parts and remaining instructor requirements.
Do not interpret mock results as evidence of agent quality or retrieval accuracy.
Real data, gold labels, experiments, and domain approval remain team work.
