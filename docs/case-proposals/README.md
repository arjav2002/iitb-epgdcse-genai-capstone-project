# Candidate cases

These are candidate evaluation cases. A downstream repository fixed a CVE in a library
that it uses. The CVE record does not name the repository.


One file for each candidate. Write `yes` or `no` after `Decision:` in each file.
At most 2 of 60 cases can be pure upgrades.


Candidates with a public deliberation are the strongest. In these cases, the maintainers
discussed the impact and chose a tradeoff.


The use case is not decided yet. This list is only for review.


## Shortlisted (case folders at the tag `cve-workflow-v1`)

| Candidate | Repository | CVE and package | Fix type | Deliberation |
|---|---|---|---|---|
| [import-x-minimatch-v11-refactor](import-x-minimatch-v11-refactor.md) | un-ts/eslint-plugin-import-x | CVE-2026-118764 `minimatch` | Code change and support range | Yes |
| [eslint-minimatch-v11-range](eslint-minimatch-v11-range.md) | eslint/eslint | CVE-2026-118764 `minimatch` | Major upgrade after a usage check | Yes |
| [astraya-dev-only-not-reachable](astraya-dev-only-not-reachable.md) | nrosier/astraya | CVE-2026-118764, CVE-2026-118773 | Not reachable; alert dismissed | Yes |
| [secure-exchange-no-forced-override](secure-exchange-no-forced-override.md) | LowcountryDigitalWorks/secure-exchange | CVE-2026-118764 `minimatch` | Deferred to upstream | Yes |
| [dollhouse-runtime-npm-bundle](dollhouse-runtime-npm-bundle.md) | DollhouseMCP/mcp-server | CVE-2026-118773 `glob` | Remove npm from runtime image | Yes |
| [zaghlol-transitive-pin](zaghlol-transitive-pin.md) | Amr905/zaghlol | CVE-2026-118750 `Microsoft.AspNetCore.WebUtilities` | Transitive pin (upgrade only) | No |


## Waiting for a decision

| Candidate | Repository | CVE and package | Fix type | My view |
|---|---|---|---|---|
| [best-practices-badge-vary-format](best-practices-badge-vary-format.md) | ossf/best-practices-badge | CVE-2026-126073 `actionpack` | Code and config | Include |
| [crowi-mongoose-api-break](crowi-mongoose-api-break.md) | crowi/crowi | CVE-2026-125116 `mongoose` | Upgrade with breaking changes | Include |
| [fizzy-drop-forwarded-header](fizzy-drop-forwarded-header.md) | basecamp/fizzy | CVE-2026-126083 `actionpack` | Code | Include |
| [lago-forwarded-priority](lago-forwarded-priority.md) | getlago/lago-api | CVE-2026-126083 `actionpack` | Code and config | Include |
| [mastodon-flox-rails-compat](mastodon-flox-rails-compat.md) | justincastilla/mastodon-flox | CVE-2026-126073, CVE-2026-126083 | Code | Include |
| [writebook-drop-forwarded-header](writebook-drop-forwarded-header.md) | basecamp/writebook | CVE-2026-126083 `actionpack` | Code and config | Include |
| [project-hydra-runtime-image](project-hydra-runtime-image.md) | HydraProyect/Project-Hydra | CVE-2026-114147 | Upgrade in two places | Include as a control |
| [dfe-hyperdx-mongoose-override](dfe-hyperdx-mongoose-override.md) | hyperi-io/dfe-hyperdx | CVE-2026-125116 `mongoose` | Override pin and a test | Possible control |
| [blazorspark-aspire](blazorspark-aspire.md) | BlazorData-Net/BlazorSpark | CVE-2026-120006 | Upgrade, maybe an API change | Weak |
| [openproject-messagepack-patch](openproject-messagepack-patch.md) | opf/openproject | CVE-2026-126075 `activesupport` | Upgrade; removes a workaround | Weak |
| [behalf-mongoose](behalf-mongoose.md) | BehalfID/behalf | CVE-2026-125116 `mongoose` | Upgrade only | Exclude |
| [herossid-aspire](herossid-aspire.md) | KoalaFacts/HeroSSID | CVE-2026-120006 | Upgrade only | Exclude |
| [nzsl-share-activestorage](nzsl-share-activestorage.md) | ackama/nzsl-share | CVE-2026-126085 `activestorage` | Upgrade only | Exclude |
| [personaldatawarehouse-aspire](personaldatawarehouse-aspire.md) | BlazorData-Net/PersonalDataWarehousePOC | CVE-2026-120006 | Upgrade only | Exclude |
| [redmist-aspnetcore](redmist-aspnetcore.md) | bgriggs/redmist-timing-scoring-backend | CVE-2026-114147 | Upgrade only | Exclude |