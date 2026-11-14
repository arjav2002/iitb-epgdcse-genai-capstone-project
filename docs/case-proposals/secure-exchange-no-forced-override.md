# LowcountryDigitalWorks/secure-exchange

- CVE: CVE-2026-118764, package `minimatch`. Denial of service in glob pattern expansion. Only 11.0.1 has the fix.
- Deliberation: eslint 10 and typescript-eslint declare minimatch 10.x, so npm cannot pick 11.x. Options: a forced major override, a toolchain move, or wait for upstream.
- Choice: Refused a forced override and blocked the fix until both upstream packages publish a v11 range. Tracked upstream PRs.
- Status: Open: waits for upstream.
- My view: Possible. Good deliberation, but no code fix yet.
- Source: https://github.com/LowcountryDigitalWorks/secure-exchange/issues/32
- Decision: shortlisted. The case folder is `cases/secure-exchange-no-forced-override` at the tag `cve-workflow-v1`.
