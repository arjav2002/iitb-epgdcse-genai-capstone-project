# eslint/eslint

- CVE: CVE-2026-118764, package `minimatch`. Denial of service in glob pattern expansion. Only 11.0.1 has the fix.
- Deliberation: No 10.x fix exists. A contributor checked which minimatch APIs eslint uses: only `new Minimatch(...)` and `.match()`, which v11 keeps.
- Choice: Moved the direct range to `^11.0.1`. A major upgrade, judged safe by the usage check.
- Status: Merged (PR 21492).
- My view: Include. The decision depends on a usage check, which the system must also do.
- Source: https://github.com/eslint/eslint/issues/21463, https://github.com/eslint/eslint/pull/21492
- Decision: shortlisted. The case folder is `cases/eslint-minimatch-v11-range` at the tag `cve-workflow-v1`.
