# un-ts/eslint-plugin-import-x

- CVE: CVE-2026-118764, package `minimatch`. Denial of service in glob pattern expansion. Only 11.0.1 has the fix.
- Deliberation: Asked for a v10 backport; minimatch said no. v11 removes `makeRe`, which the plugin imports at load, so the whole plugin breaks. v10 and v11 drop Node 18, which the plugin still supports.
- Choice: Removed `makeRe` and used only `Minimatch#match`. Kept the range `^9.0.3 || ^10.1.2 || ^11.0.1`, so Node 18 users stay on v9. CI runs v11.
- Status: Merged (PR 570).
- My view: Include. Strong case: code change, plus a support-range tradeoff.
- Source: https://github.com/un-ts/eslint-plugin-import-x/issues/569, https://github.com/un-ts/eslint-plugin-import-x/pull/570
- Decision: shortlisted. The case folder is `cases/import-x-minimatch-v11-refactor` at the tag `cve-workflow-v1`.
