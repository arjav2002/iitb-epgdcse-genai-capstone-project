# Amr905/zaghlol

- CVE: CVE-2026-118750, package `Microsoft.AspNetCore.WebUtilities`. ASP.NET Core denial of service.
- How the repo fixed it: Pinned the transitive `Microsoft.AspNetCore.WebUtilities` 2.3.14, which comes in through WireMock.
- Fix type: Upgrade (transitive pin)
- Not part of the CVE fix: A compose environment variable.
- My view: Include as a control.
- Source: https://github.com/Amr905/zaghlol/commit/af1f9adb67
- Decision: shortlisted. The case folder is `cases/zaghlol-transitive-pin` at the tag `cve-workflow-v1`.
