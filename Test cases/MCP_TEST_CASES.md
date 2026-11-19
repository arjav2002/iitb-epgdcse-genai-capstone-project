# MCP Tool Test Cases (`cve_intel_mcp.py`)

## Status: existing vs created

- **Existed before:** `cve_intel_mcp.py` includes a built-in `--selftest` that runs **5 read checks** only: `get_cve`, `list_risks`, `list_products`, `get_data_freshness`, `run_readonly_sql`.
- **No comprehensive MCP test suite existed** in the workspace for all tools.
- **Created now (this folder):**
  - `mcp_test_cases.json` — structured test case definitions covering **all 47 MCP tools** (inputs, expected output validations, DB/write/external flags, notes).
  - `test_mcp_tools.py` — test runner that imports and calls tool functions from `cve_intel_mcp.py`, validates outputs against the case expectations, and can emit a JSON report.

## Tool coverage (47 tools)

| Group | Tools | Access | Impl notes |
|---|---:|---|---|
| `cve-mcp` | 21 | 18 read, 3 write | CVE intel, MITRE, risk, policy, knowledge, assessments |
| `inventory-mcp` | 21 | 20 read, 1 write | assets/products/exposure/impact/ops, schema/freshness, `run_readonly_sql` |
| `evidence-web-mcp` | 5 | 5 read (some with side effects) | vendor refs, fetch/cache pages, optional web search |

**All 47 tool names:** `get_cve`, `get_cve_timeline`, `list_advisories`, `get_fixed_versions`, `get_exploits`, `get_epss_history`, `search_cves`, `get_attack_mapping`, `get_cwe`, `get_capec`, `get_attack_technique`, `get_mitigations`, `search_knowledge`, `get_passage`, `score_risk`, `compute_due_date`, `check_policy`, `eol_status`, `create_assessment_draft`, `record_assessment`, `record_lesson`, `find_exposures`, `list_asset_findings`, `get_asset`, `get_asset_software`, `search_assets`, `get_product`, `list_products`, `list_product_cis`, `list_product_exposures`, `get_cve_impact`, `get_dependencies`, `get_component_impact`, `where_used`, `list_risks`, `get_finding_history`, `next_maintenance_window`, `check_change_constraints`, `set_finding_status`, `run_readonly_sql`, `describe_schema`, `get_data_freshness`, `get_vendor_references`, `get_technology_references`, `fetch_reference`, `list_fetchable_references`, `web_search`.

## Test case design

- **Positive/structure checks (DB-backed):** valid JSON array/object, not an error, and expected keys present on non-empty results (e.g. `cve_id`, `priority`, `risk_score`, `ci_ref`, `passage_id`, etc.). Empty results are allowed where the tool legitimately may return none for the sample/environment.
- **Validation-only (no DB required):** `run_readonly_sql` negative cases assert deterministic error codes **without needing query execution**: `EMPTY_SQL`, `ONLY_SELECT`, `SINGLE_STATEMENT_ONLY`, `FORBIDDEN_KEYWORD`.
- **Graceful/config behavior:** `web_search` expects `NOT_CONFIGURED` when `WEB_SEARCH.enabled` is false (default). `fetch_reference` includes a disallowed-URL case expecting `URL_NOT_ALLOWED` (allow-list check); a successful fetch is external and writes cached passages, so it is flagged.
- **Write/destructive (skipped by default):** `create_assessment_draft`, `record_assessment`, `record_lesson`, `set_finding_status` require valid pre-existing IDs/hashes and mutate state — run only with `--include-writes` and correct args.
- **Environment placeholders:** cases use `CI_REF_EXAMPLE`, `PRODUCT_CODE_EXAMPLE`, `CVE-2024-23897`, etc. Replace placeholders in `mcp_test_cases.json` with values present in your DB for meaningful positive hits.

## How to run

From `D:\Mrunal\ePGD\genai\capstone\MCP` (with `mcp` and `psycopg` installed and DB config set in `cve_intel_mcp.py`):

```bash
# List all tools/cases
python test_mcp_tools.py --list

# Run only non-DB validation cases (safe quick check, e.g. run_readonly_sql guards, web_search not-configured)
python test_mcp_tools.py

# Run DB-backed read cases (recommended baseline for "test output of all read tools")
python test_mcp_tools.py --include-db

# Run a subset
python test_mcp_tools.py --include-db --only get_cve,search_cves,list_risks
python test_mcp_tools.py --include-db --server evidence-web-mcp

# Include write/external cases (use with care on a non-production DB)
python test_mcp_tools.py --include-db --include-writes --include-external

# Save a JSON report
python test_mcp_tools.py --include-db --report mcp_test_report.json
```

## Output interpretation

- **PASS:** tool returned output matching the case's expected type/keys/error contract.
- **FAIL:** output did not meet expectations (e.g. missing expected keys, unexpected error for a positive case).
- **ERR:** exception calling the tool or tool not callable (often DB connectivity/config/import issues).
- **SKIP:** case gated off by flags (`requires DB`, `write case`, `external case`).

A "positive" DB case may still return an empty array when the sample ID/data is absent in your dataset — the runner allows empty where noted; for strict environment-specific assertions, tighten `expect` and supply real IDs.

## Quick reference: special behaviors

- `search_knowledge`: keyword fallback when embeddings disabled; may be empty if corpus not ingested.
- `check_policy`: may return empty until governance rules are seeded.
- `score_risk` / `compute_due_date`: no row if CVE does not affect inventory.
- `fetch_reference`: only fetches URLs that are the CVE's own links or on an allowed vendor domain; successful fetch caches chunks (write side effect) and may embed.
- `run_readonly_sql`: enforces single `SELECT/WITH`, blocks dangerous keywords, runs in read-only transaction with timeout/limit.