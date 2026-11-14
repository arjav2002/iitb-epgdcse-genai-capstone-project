# justincastilla/mastodon-flox

- CVE: CVE-2026-126073 and CVE-2026-126083, package `actionpack`. Cache poisoning through content negotiation, and IP spoofing through `Forwarded`.
- How the repo fixed it: Upgraded Rails. Set fixed formats on federation routes. Changed its own `RemoteIp` patch to also check `Forwarded` for spoofing.
- Fix type: Code
- Not part of the CVE fix: None.
- My view: Include. Covers 2 CVEs; overlaps with best-practices-badge.
- Source: https://github.com/justincastilla/mastodon-flox/commit/387af8db2e
- Decision:
