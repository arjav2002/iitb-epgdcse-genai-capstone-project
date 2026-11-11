# BlazorData-Net/BlazorSpark

- Commit: https://github.com/BlazorData-Net/BlazorSpark/commit/594ead7d55
- CVE: CVE-2026-120006, package `Aspire.Hosting.AppHost` (NuGet)
- Type: More than an upgrade
- Fix: Upgrade breaks an API: `AddAzureBlobClient` becomes `AddAzureBlobServiceClient` in 2 files. Adds `aspire.config.json`.
- My view: Include.
- Decision:
