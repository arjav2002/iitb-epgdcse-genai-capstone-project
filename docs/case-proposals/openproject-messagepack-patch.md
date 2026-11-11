# opf/openproject

- CVE: CVE-2026-126075, package `activesupport`. XSS through the MessagePack serializer and `SafeBuffer`.
- How the repo fixed it: Earlier, it had its own patch for MessagePack `SafeBuffer` handling. This commit upgrades Rails and removes that patch, because Rails now has the fix.
- Fix type: Upgrade (removes a local workaround)
- Not part of the CVE fix: None.
- My view: Weak. The interesting step, the local workaround, is in an earlier commit. I can look for that commit.
- Source: https://github.com/opf/openproject/commit/9605967246
- Decision:
