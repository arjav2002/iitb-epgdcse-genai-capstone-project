# DollhouseMCP/mcp-server

- CVE: CVE-2026-118773 and others, package `glob, minimatch, and npm's bundled packages`. Findings in the npm copy bundled in the runtime image.
- Deliberation: Option 1: patch the bundled npm leaf packages. Option 2: remove npm and npx from the final runtime image and change operator commands. Both must keep existing features.
- Choice: Prefers option 2. A seven-file patch exists with reviews, but it is not merged.
- Status: Open: patch not merged.
- My view: Possible later. Rich options, but the outcome is not final.
- Source: https://github.com/DollhouseMCP/mcp-server/issues/3065
- Decision: shortlisted. The case folder is `cases/dollhouse-runtime-npm-bundle` at the tag `cve-workflow-v1`.
