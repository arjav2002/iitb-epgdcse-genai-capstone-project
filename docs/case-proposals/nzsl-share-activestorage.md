# ackama/nzsl-share

- CVE: CVE-2026-126085, package `activestorage`. File size limits bypassed in direct uploads to Google Cloud Storage.
- How the repo fixed it: Upgraded Rails.
- Fix type: Upgrade only
- Not part of the CVE fix: A sanitizer change for a Rails behavior change.
- My view: Exclude. I did not check that it uses GCS.
- Source: https://github.com/ackama/nzsl-share/commit/419f6e590e
- Decision:
