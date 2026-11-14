# BehalfID/behalf

- CVE: CVE-2026-125116, package `mongoose`. Discriminator values such as `constructor` bypass schema casting.
- How the repo fixed it: Upgraded mongoose to 9.12.1.
- Fix type: Upgrade only
- Not part of the CVE fix: An open-redirect fix in 7 files.
- My view: Exclude.
- Source: https://github.com/BehalfID/behalf/commit/61292c0ede
- Decision:
