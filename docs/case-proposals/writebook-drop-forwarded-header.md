# basecamp/writebook

- Commit: https://github.com/basecamp/writebook/commit/0534799442
- CVE: CVE-2026-126083, package `actionpack` (RubyGems)
- Type: More than an upgrade
- Fix: New middleware drops a client-sent `Forwarded` header, plus a test.
- My view: Include. Strong case: the fix is app code.
- Decision:
