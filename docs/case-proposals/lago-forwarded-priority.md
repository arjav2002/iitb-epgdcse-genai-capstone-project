# getlago/lago-api

- Commit: https://github.com/getlago/lago-api/commit/150cb0e486
- CVE: CVE-2026-126083, package `actionpack` (RubyGems)
- Type: More than an upgrade
- Fix: Rails upgrade, plus `Rack::Request.forwarded_priority = [:x_forwarded]`, plus a spec.
- My view: Include. Third fix style for the same CVE.
- Decision:
