# basecamp/fizzy

- CVE: CVE-2026-126083, package `actionpack`. IP spoofing through the `Forwarded` header in `RemoteIp`.
- How the repo fixed it: Deletes the client-sent `Forwarded` header in its existing True-Client-IP middleware, so the CDN address always wins. Added a test.
- Fix type: Code
- Not part of the CVE fix: None.
- My view: Include. Same CVE as writebook, different place.
- Source: https://github.com/basecamp/fizzy/commit/3f63bf8660
- Decision:
