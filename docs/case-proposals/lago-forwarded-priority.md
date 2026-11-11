# getlago/lago-api

- CVE: CVE-2026-126083, package `actionpack`. IP spoofing through the `Forwarded` header in `RemoteIp`.
- How the repo fixed it: Upgraded Rails. Set `Rack::Request.forwarded_priority = [:x_forwarded]`, so Rack ignores `Forwarded`. Protects per-IP auth limits. Added a spec.
- Fix type: Code and config
- Not part of the CVE fix: None.
- My view: Include. Third fix style for the same CVE.
- Source: https://github.com/getlago/lago-api/commit/150cb0e486
- Decision:
