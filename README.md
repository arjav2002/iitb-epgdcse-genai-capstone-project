# CVE Response Assurance Engine

This repository is the backend skeleton for an evidence-based CVE response system. The intended product will **detect** affected assets, **assess** deployment-specific exposure, and **remediate** through plans checked against uptime, deadlines, tests, and approval rules. This first increment only records a case and establishes the database, LangGraph, model, and MCP boundaries. It does not issue an exposure finding or approve a change.

The IITB capstone team owns this project.

## Case input and API

An intake request contains a CVE ID, at least one asset with a product and version, deployment facts, and operational constraints. Source code and logs are not required. When the eventual assessment lacks a critical fact, it must report that exposure is not yet confirmed.

| Route | Current behavior |
| --- | --- |
| `POST /api/v1/cases` | Validate and store a case; return `201` with its UUID and input snapshot. |
| `GET /api/v1/cases/{id}` | Return the stored case or `404`. |
| `GET /healthz` | Liveness check. |
| `GET /readyz` | PostgreSQL readiness check. |
| `GET /metrics` | Basic HTTP request metrics. |

Example synthetic input:

```json
{
  "cve_id": "CVE-2099-0001",
  "assets": [
    {"name": "finance-api", "product": "example-logging-core", "version": "1.0.0"}
  ],
  "deployment_facts": {"replicas": 3, "outbound_access": false},
  "operational_constraints": {"minimum_healthy_replicas": 2}
}
```

Use only synthetic data in this local skeleton. It has no production identity or authorization layer. Docker Compose binds the API and PostgreSQL ports to `127.0.0.1`.

## Architecture

The `cases` feature follows `routes → controllers → services → repositories → models`, with Pydantic request/response schemas and request-scoped dependencies. Routes handle HTTP; services own use-case behavior; repositories own database access. Future intelligence, assessment, and remediation features will use the same module layout when implemented. See the [initial architecture guide](docs/init-guide.md) for the folder map and ownership of each component.

PostgreSQL 17 stores case input snapshots through SQLAlchemy async sessions and `asyncpg`. The PostgreSQL image includes pgvector, and Alembic enables its `vector` extension in migration `0002_pgvector`. No embeddings or vector search are implemented yet. Alembic owns the application schema. The LangGraph checkpointer uses its own PostgreSQL tables through `psycopg`; those tables are initialized by the checkpointer package, not Alembic. The current graph loads a case and ends at `awaiting_evidence` without making a recommendation.

One local FastMCP server exposes read-only `read_case_input` and `lookup_cve_fixture` tools. The CVE record is deliberately synthetic and labelled `synthetic_fixture`; no live CVE or vendor source is fetched. The OpenRouter adapter is configured for the exact model ID `openai/gpt-6-sol` as of 8 November 2026. It validates structured responses, times out, retries transient failures, and logs token use. No API route calls the model yet, and an API key is not needed to create cases.

## Local setup

Install Docker Compose and `uv`. Copy `.env.example` to an ignored `.env`, then set a local `CVE_POSTGRES_PASSWORD`. Do not commit `.env` or use real company data.

```bash
cp .env.example .env
docker compose up --build
```

Open `http://127.0.0.1:8000/docs` for the generated API contract. Compose runs the migration before starting the API and uses a new named volume, leaving the previous generic database volume intact. The old database is incompatible with this baseline.

For native development, set `CVE_DATABASE_URL` in `.env` to the local PostgreSQL URL (`postgresql+asyncpg://cve_response:<local-password>@127.0.0.1:55432/cve_response`), then run:

```bash
uv sync --locked --all-groups
docker compose up -d postgres
uv run --locked alembic upgrade head
uv run --locked cve-api
```

`cve-mcp` starts the local MCP server over stdio. Set `CVE_OPENROUTER_API_KEY` only when manually exercising the model adapter; the key is never required by CI.

## Checks

Set `CVE_TEST_DATABASE_URL` to a **disposable migrated PostgreSQL 17 database with pgvector**, separate from any data you want to keep. CI provisions one automatically. Then run:

```bash
uv run --locked ruff check src tests migrations
uv run --locked ruff format --check src tests migrations
uv run --locked ty check src tests migrations --error-on-warning
uv run --locked alembic check
uv run --locked pytest tests/unit tests/integration --cov=cve_response --cov-report=term-missing --cov-fail-under=70
uv export --locked --all-groups --no-emit-project -o /tmp/cve-requirements.txt > /dev/null
uv run --locked pip-audit -r /tmp/cve-requirements.txt --disable-pip
```

The GitHub workflow runs these quality checks, a migration round trip, and unit/integration tests on pushes and pull requests. Tests use mocked model HTTP and deterministic MCP fixtures; they make no live model or vulnerability-feed requests.

The team database path is four isolated developer databases → disposable CI database → shared Neon `development` branch → Neon `main` production branch. Each branch receives reviewed Alembic migrations using its own credentials; database contents are not promoted by merging Git branches. Neon connections and cloud deployment are planned, not configured in this skeleton. See the [architecture guide](docs/init-guide.md#database-environments).
