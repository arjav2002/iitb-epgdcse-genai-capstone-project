# ackama/nzsl-share

- Commit: https://github.com/ackama/nzsl-share/commit/419f6e590e
- CVE: CVE-2026-126085, package `activestorage` (RubyGems)
- Type: More than an upgrade
- Fix: Rails upgrade, plus `strip_tags` replaced by `full_sanitizer.sanitize` to keep quotes.
- My view: Weak. The code change is an upgrade side effect, not the CVE fix.
- Decision:
