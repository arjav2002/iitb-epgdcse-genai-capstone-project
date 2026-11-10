# Backend modules

The package uses feature modules. Each module keeps its controllers, services,
and models together. This layout does not select a use case or change the graph.


```text
src\capstone\
  api.py                          App composition and operational endpoints
  cli.py                          Existing capstone commands
  core\
    config.py                     TOML configuration and validation
    dependencies.py               Shared API authentication and dependencies
    models.py                     Shared strict-model base
    repositories.py               Memory and PostgreSQL storage adapters
    runtime.py                    Resources, checkpoints, and runtime wiring
    security.py                   Approval signatures and data protection
  modules\
    deliberation\
      controllers\cases.py        Cases, execution, review, SSE, and export
      models\                     Decision and evaluation contracts
      services\                   Workflow, agents, policy, and evaluation
    knowledge\
      controllers\passages.py     Passage listing and file ingestion
      models\                     Passage and ingestion contracts
      services\                   Files, ingestion, and retrieval
    memory\
      controllers\memory.py       Memory and lesson endpoints
      models\                     Lesson submission and review contracts
      services\memory.py          Reviewed memory and retention behavior
    tools\
      clients\mcp.py              Stdio and HTTP MCP transport
      controllers\mcp.py          Four existing MCP server endpoints
      models\                     Typed tool inputs, outputs, and specifications
      services\tools.py           Tool permissions, dispatch, and extensions
```


Controllers translate HTTP or MCP requests. Services own behavior. Models define
validated contracts. Shared resources stay in `core`; do not copy them per module.


The existing storage adapters remain shared because they store cases, evidence,
events, and approved decisions in the same database. Their transaction and approval
checks are unchanged. Alembic still owns the same application tables.


Add a module when there is implemented behavior to put in it. Register its router
in `api.py`, and use the shared authentication dependency for protected endpoints.
Do not add empty authentication, CVE, or other domain modules.


Agent names, tasks, models, tools, contracts, and graph edges remain in `configs`.
The existing API paths, `capstone` commands, four MCP servers, memory switch,
approval flow, and configuration overlays are preserved.
