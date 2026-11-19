param(
  [ValidateSet('safe', 'db', 'db-report', 'all')]
  [string]$Mode = 'db-report'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

switch ($Mode) {
  'safe' {
    # Validation-only/config checks (no DB required): run_readonly_sql guards + web_search NOT_CONFIGURED
    python .\test_mcp_tools.py
  }
  'db' {
    # DB-backed read cases (baseline) - tailored for cve_datastore (localhost:1465, readonly)
    python .\test_mcp_tools.py --include-db
  }
  'db-report' {
    # DB-backed read cases + JSON report
    python .\test_mcp_tools.py --include-db --report .\mcp_test_report.json
  }
  'all' {
    # Includes write/destructive and external cases - USE WITH CAUTION on a safe/test DB only
    python .\test_mcp_tools.py --include-db --include-writes --include-external --report .\mcp_test_report_full.json
  }
}
