# HydraProyect/Project-Hydra

- CVE: CVE-2026-114147, package `Microsoft.AspNetCore.SignalR.StackExchangeRedis`. ASP.NET Core denial of service.
- How the repo fixed it: Upgraded the ASP.NET Core packages to 10.0.15, and also the runtime base image in `Dockerfile`, because the shared framework comes from the image.
- Fix type: Upgrade in two places
- Not part of the CVE fix: None.
- My view: Include as a control. Needs both places, so it is harder than a plain bump.
- Source: https://github.com/HydraProyect/Project-Hydra/commit/fe49f109c6
- Decision:
