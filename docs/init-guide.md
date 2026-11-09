# Initial architecture guide

This guide maps the backend skeleton for the CVE Response Assurance Engine. The planned product follows **Detect → Assess → Remediate**. Today, the API validates and stores a CVE case; the graph stops at `awaiting_evidence`. It does not determine exposure or approve remediation.

## Folder map

| Path | Responsibility |
| --- | --- |
| `src/cve_response/main.py` | Build the FastAPI app, register routes, health checks, and metrics. |
| `src/cve_response/core/config.py` | Read and validate environment settings. |
| `src/cve_response/core/database.py` | Create async SQLAlchemy engines and sessions. |
| `src/cve_response/modules/cases/routes/` | Translate HTTP requests and responses. |
| `src/cve_response/modules/cases/controllers/` | Coordinate the case use case for routes. |
| `src/cve_response/modules/cases/services/` | Own case creation and lookup behavior. |
| `src/cve_response/modules/cases/repositories/` | Read and write cases in PostgreSQL. |
| `src/cve_response/modules/cases/models/` | Define the persisted SQLAlchemy case model. |
| `src/cve_response/modules/cases/schemas/` | Validate request and response data with Pydantic. |
| `src/cve_response/modules/cases/dependencies.py` | Provide request-scoped service dependencies. |
| `src/cve_response/orchestration/` | Define typed LangGraph state and PostgreSQL checkpoint wiring. |
| `src/cve_response/integrations/openrouter.py` | Configure the async model client and validate structured responses. |
| `src/cve_response/mcp/` | Expose and consume typed, read-only case and synthetic CVE fixture tools. |
| `migrations/versions/` | Version the application database schema and pgvector extension. |
| `tests/unit/` and `tests/integration/` | Check validation and adapters, then real PostgreSQL behavior. |
| `.github/workflows/cve-backend.yml` | Run lint, types, tests, migrations, coverage, and dependency audit on pushes and PRs. |

The `cases` module is the pattern for later features. Add another module only when it has its own behavior. Keep HTTP handling in routes, case rules in services, and SQL in repositories.

## Current data flow

1. `POST /api/v1/cases` validates a CVE ID, versioned assets, deployment facts, and operational constraints.
2. The case service saves a validated input snapshot through an async repository and returns a UUID.
3. `GET /api/v1/cases/{id}` reads that snapshot or returns `404`.
4. The standalone graph can load a case and persist an `awaiting_evidence` checkpoint. No API route starts analysis yet.

## Database ownership

`0001_cve_cases` creates the `cases` table. `0002_pgvector` enables the PostgreSQL `vector` extension. Docker Compose and CI use a PostgreSQL 17 image with pgvector installed. There is no embedding column or vector index until a retrieval feature needs one. LangGraph creates and manages its own checkpoint tables; Alembic excludes those tables from schema drift checks.

The database is a fresh development schema. The old generic scaffold's data and pgvector migration are not imported. See the [README](../README.md) for setup, migration, and check commands.

## Database environments

The four developers each run their own local PostgreSQL 17 database with pgvector. They apply Alembic migrations and run local checks against their own disposable test database. CI uses a separate disposable PostgreSQL database for the same migration and integration checks.

After local and CI checks pass, the team validates the candidate against the shared **Neon `development` database branch**. Once the code and schema change is reviewed and ready for release, the team applies the same Alembic migrations to the separate **Neon `main` production database branch**. Git branches and Neon database branches are separate: merging code does not copy data or automatically migrate a Neon branch. Each environment has its own connection URL and credentials.

The current repository automates local and CI checks only. Neon credentials, cloud checks, production migration automation, and deployment are not configured in this skeleton. Never point `CVE_TEST_DATABASE_URL` or the destructive migration round-trip check at either shared Neon branch, and do not put Neon connection strings in the repository.

## Current boundaries

- The FastMCP server reads stored case inputs and a labelled synthetic CVE fixture. It does not fetch live advisories or accept arbitrary paths, URLs, SQL, or commands.
- The OpenRouter adapter is configured for `openai/gpt-6-sol`, but case creation does not call a model. CI mocks outbound model HTTP.
- Use synthetic data only. Authentication, real CVE feeds, exposure decisions, remediation verification, and the UI are later work.
