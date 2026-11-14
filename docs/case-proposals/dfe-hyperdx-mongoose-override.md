# hyperi-io/dfe-hyperdx

- CVE: CVE-2026-125116, package `mongoose`. Discriminator values such as `constructor` bypass schema casting.
- How the repo fixed it: Forces mongoose `^6.13.12` with an override, to stay on the 6.x line. Adds a regression test that a request body cannot pollute `Object.prototype`.
- Fix type: Upgrade (override pin) plus a test
- Not part of the CVE fix: An OSV scanner ignore entry for a different package.
- My view: Possible control. Note: the test is for a sibling mongoose advisory.
- Source: https://github.com/hyperi-io/dfe-hyperdx/commit/95add29b30
- Decision:
