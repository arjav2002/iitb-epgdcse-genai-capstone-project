# ossf/best-practices-badge

- CVE: CVE-2026-126073, package `actionpack`. Cache poisoning through content negotiation.
- How the repo fixed it: Upgraded Rails. Gave CDN-cached routes a fixed format, so Rails does not negotiate the format and the new `Vary: X-Requested-With` does not split the CDN cache. Updated tests.
- Fix type: Code and config
- Not part of the CVE fix: Other gem bumps.
- My view: Include.
- Source: https://github.com/ossf/best-practices-badge/commit/100a704da6
- Decision:
