# BlazorData-Net/BlazorSpark

- CVE: CVE-2026-120006, package `Aspire.Hosting.AppHost`. Aspire elevation of privilege.
- How the repo fixed it: Upgraded Aspire to 13.6.5. Renamed `AddAzureBlobClient` to `AddAzureBlobServiceClient` in 2 files, probably because the new version changed the API.
- Fix type: Upgrade, maybe with an API change
- Not part of the CVE fix: A new `aspire.config.json`.
- My view: Weak. I must confirm that the rename comes from the upgrade.
- Source: https://github.com/BlazorData-Net/BlazorSpark/commit/594ead7d55
- Decision:
