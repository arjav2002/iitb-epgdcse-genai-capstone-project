# basecamp/writebook

- CVE: CVE-2026-126083, package `actionpack`. IP spoofing through the `Forwarded` header in `RemoteIp`.
- How the repo fixed it: Upgraded Rails. Added a middleware that deletes any client-sent `Forwarded` header, because its proxy only sets `X-Forwarded-For`. Added a sign-in test.
- Fix type: Code and config
- Not part of the CVE fix: None.
- My view: Include.
- Source: https://github.com/basecamp/writebook/commit/0534799442
- Decision:
