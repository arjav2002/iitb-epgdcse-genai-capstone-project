# crowi/crowi

- CVE: CVE-2026-125116, package `mongoose`. Discriminator values such as `constructor` bypass schema casting.
- How the repo fixed it: Upgraded mongoose to 9.12.1. Changed `find(filter, projection)` calls to `.select()`, and changed the Jest config, because the new driver breaks them.
- Fix type: Upgrade with breaking changes
- Not part of the CVE fix: None.
- My view: Include. The fix is an upgrade, but the upgrade needs code changes.
- Source: https://github.com/crowi/crowi/commit/1f3008934b
- Decision:
