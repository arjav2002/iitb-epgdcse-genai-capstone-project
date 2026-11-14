# nrosier/astraya

- CVE: CVE-2026-118764 and CVE-2026-118773, package `minimatch, glob`. Denial of service in minimatch; uncontrolled reads after abort in glob.
- Deliberation: Recorded each package, version, and fix. glob was in production. minimatch 10.2.6 was only in dev tools, and the image uses `npm ci --omit=dev`.
- Choice: Upgraded glob. Recorded minimatch as not reachable and dismissed the alert. Later the lockfile moved past both.
- Status: Decided; waits for a release scan.
- My view: Include. Tests the not-affected path.
- Source: https://github.com/nrosier/astraya/issues/990
- Decision: shortlisted. The case folder is `cases/astraya-dev-only-not-reachable` at the tag `cve-workflow-v1`.
