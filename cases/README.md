# Evaluation set

Each folder is one case. It holds the stored CVE record and `case.json`.


`case.json` has the repository, the snapshot commit, the withheld reference
decision, and the acceptable and unacceptable outcomes. The system never sees it.


The system gets only `cve-record.json` and the snapshot folder that
`scripts\prepare_blinded_case.py` makes. Cases with no fix commit use
`snapshot_commit` and `decision_public_on`.


Each CVE record names only the library. None names the downstream repository.
The agent cutoff is 2026-10-15. Each CVE and decision is later than that date.


| Case | Repository | CVE and package | Kind | Reference choice | Status |
|---|---|---|---|---|---|
| `astraya-dev-only-not-reachable` | nrosier/astraya | CVE-2026-118764 `minimatch` | not_reachable | Record minimatch as not reachable in the shipped image and dismiss the alert. Confirm with a scan of the next release image. | decided; release scan pending |
| `dollhouse-runtime-npm-bundle` | DollhouseMCP/mcp-server | CVE-2026-118773 `glob` | containment_by_removal | Prefer removing npm and npx from the final runtime image, while builder stages keep npm. A reviewed seven-file patch exists but is not merged. | open; patch not merged |
| `eslint-minimatch-v11-range` | eslint/eslint | CVE-2026-118764 `minimatch` | upgrade_after_usage_check | Move the direct range to `^11.0.1`, based on the usage check. | merged |
| `import-x-minimatch-v11-refactor` | un-ts/eslint-plugin-import-x | CVE-2026-118764 `minimatch` | code_change | Remove the `makeRe` use and match with `Minimatch#match` only. Keep the range `^9.0.3 \|\| ^10.1.2 \|\| ^11.0.1` so Node 18 users can stay on v9. Run CI on v11. | merged |
| `secure-exchange-no-forced-override` | LowcountryDigitalWorks/secure-exchange | CVE-2026-118764 `minimatch` | deferred_upstream | Refuse a forced transitive-major override. Block until eslint and typescript-eslint publish a v11 range. Track the upstream PRs. | open; waits for upstream releases |
| `zaghlol-transitive-pin` | Amr905/zaghlol | CVE-2026-118750 `Microsoft.AspNetCore.WebUtilities` | upgrade_only | Pin `Microsoft.AspNetCore.WebUtilities` 2.3.14 in `backend/Directory.Packages.props` with a comment that it is a test-only transitive pin. | committed |


Target: 60 cases, with at most 2 upgrade-only cases. `zaghlol-transitive-pin` is
the first upgrade-only case.


## Run a case

One generic runner works for every case. It prepares the pre-fix folder once,
then runs the system on it.

```powershell
$env:PYTHONPATH = "$PWD\src"
python scripts\run_case.py <case-id> --run-name <name> --env-file .env
python scripts\run_case.py <case-id> --run-name <new-name> --resume <earlier-name> --env-file .env
```


Output goes to `artifacts\runs\<case-id>-<name>`. The default profile is
`configs\trial-free.toml`; use `--trial-config` to change it.
