# CVE and repository recommendation trial

Evaluation calls the main engine once. The engine executes the configured source
profile and returns a typed result. It does not read `.env`; set
`CAPSTONE_MODEL_KEY` in the process environment.


This single-case pilot does not meet all assessed capstone requirements.
It follows the configured runtime model mapping, but it does not claim full
instructor compliance.


## Use case

A CVE is published for a product, usually a library or framework. A team that
uses that product as a dependency must decide how to protect its own repository.


The system receives the CVE record and the team's repository folder. It finds
whether the folder uses the affected product, which version it uses, and whether
it reaches the affected behavior. Then it proposes and ranks remediation options.


The affected product's own repository is not the main target. The prompts still
allow it, so the same engine also works when the folder is the product itself.


## Case selection criteria

A historical evaluation case must meet all of these rules:

1. The CVE affects a dependency of the target repository, not the target itself.
2. The CVE record does not name the target repository. It names only the product.
3. The target repository used an affected version of the product at some commit.
4. A later public commit in the target repository fixed its exposure. This commit
   is the withheld answer for the evaluator.
5. The fix needs more than a version upgrade. For example, it changes calling
   code, configuration, or input handling, or the upgrade breaks an API. One or
   two cases in the set can be pure version upgrades, as a control.
6. The CVE and the target fix were published after the model's release date,
   when such a case exists. Otherwise the report states the contamination risk.
7. The trial gets the commit just before the target fix, without `.git`.


The target set is 60 cases. At most two of them are pure version upgrades.


The CVE record can stay unchanged for these cases. The product's fix is public
when the CVE is published, and a real downstream team can also see it. The
record does not contain the target repository's own fix.


The FOSSBilling case below does not meet rules 1 and 2. The record names the
target product. It is kept as a first pilot only.


## Current live pilot status

The selected case is FOSSBilling support-note stored XSS, `CVE-2026-111048`.
Its financial-software purpose is public; no actual bank deployment is claimed.
The source fix and public disclosure are from October 2026.


Seven model stages reached `awaiting_human_review` in the frozen `instructor-23`
report. The critic reported no substantiated flaw; the decider requested no revision.
Zero live revision rounds occurred, with a maximum of two enabled.


The three options were creation-time sanitization, rendering-time sanitization,
and rendering-time escaping. The decider ranked them in that order and selected
creation-time sanitization.


**The selected remedy failed the static completeness assessment.** It does not
protect historical notes. A suitable display-time remedy was present, but the
compatibility analysis falsely said display-time controls leave old notes unsafe.


That false claim was present in the critic's actual input and repeated by the
decider. The critic returned no objection. Correct syntax, verified quotes, and
multiple agent stages did not ensure a correct recommendation.


No option reproduced the complete upstream layering. This was a curated development
pilot, with adaptive technical retries and compressed decision context, not an
independently authored held-out benchmark or a controlled model comparison.


No patch was applied, subject code executed, approval given, or calibrated external
judge run. No credit was purchased. Model-profile changes were declared before
the affected stages completed; there was no automatic model fallback.


The final report SHA-256 is
`974255eb0ca78e39053171a60fe2f6b3719526add4f998457bf711206946f79e`.
Raw traces, source snapshots, and evaluator-only material remain in ignored
`artifacts`. The frozen result is not rerun or changed to obtain a better ranking.


The live result predates the shared-kernel refactor. A recorded-output replay
through the new main entry point returned the same recommendation hash.
That replay used no model service and is not another model trial.


The live result also predates the two-input contract below. It used a curated
`case.json`, selected files, and compact-profile source windows. The current code
does not accept that input shape. The frozen artifacts stay unchanged.


## Free-model run with the edited record

On 2026-11-11 the paid account had no credits left. The run used
`configs\trial-free.toml`, with `nvidia/nemotron-3.5-super-vl:free` for each stage.


Inputs: `cases\CVE-2026-111048\cve-record.json` and the full pre-fix checkout.
The run reached `awaiting_human_review` with 29 model calls, 18 tool calls,
and no charge. The output is in `artifacts\runs\historical-redacted-free-03`.


The model found the sink without help: `div.innerHTML = entry.note;` in
`mod_support_tickets.html.twig`, and the store path in `Support/Service.php`.


The three options were sanitize on storage, render with `textContent`, and both
together with a CSP. The decider selected `textContent` rendering.


The withheld upstream patch makes the same template change. It also cleans the
note to plain text in `Support/Api/Admin.php` and rejects an empty result. The
third option is closest to the full patch. The selected option fixes the sink
and also protects notes that are already stored.


The upstream patch also changes a mass-mailer preview. The run did not find this
second sink, because the record does not name it.


## One engine entry point

The system takes only two inputs: one raw public CVE record and one repository
folder. Change either input without a change to code, config, or prompts.


```python
from pathlib import Path
from capstone.core.runtime import run_case

result = await run_case(
    cve="CVE-2026-111048",  # or Path("saved-cve-record.json")
    repository=Path("prepared-case") / "repo",
    config_path=Path("configs") / "trial.toml",
    output_dir=Path("artifacts") / "new-run",
)

# The result contains typed data, not a path that evaluation must parse.
if result.status == "failed":
    raise RuntimeError(result.failure)
options = result.options
decision = result.decision
critic = result.critique
review_hash = result.recommendation_hash
```

The evaluator does not call agents, manage revision rounds, or inspect a trace to
obtain the decision. Its compatibility entry point, `run_trial`, delegates once
to `run_case` and returns the report for existing callers.


`core.engine.GraphEngine` compiles and executes the graph for both the standard
decision profile and the source profile. Domain handlers belong to deliberation;
manifest-bound source tools belong to tools. Evaluation owns no graph.


The existing HTTP API, policy gates, approval flow, PostgreSQL path, and optional
memory remain part of the standard profile. The source profile deliberately
ends at read-only human review; it does not expose those production actions.


## Configured architecture

```text
Evaluator -> run_case(cve, repository, config, output)
                  |
             shared GraphEngine
                  |
Plan -> Generate options -> Specialist reviews -> Critic -> Decider
              ^                                             |
              |          request_revision, below limit      |
              +----------- Revision handler <---------------+
                                                            |
                                  no request / limit reached
                                                            v
                                                     Human review
                                                            |
                                               typed result -> Evaluator

Evaluator-only fix and rubric -> separate post-freeze comparison
```

`[graph]` declares the start. Each `[[graph.nodes]]` declares `next` or `routes`.
The list order of stage declarations does not set execution order.


Export the actual configured graph without a model call:

```powershell
capstone graph --source-config configs\trial-compact.toml
```


```toml
[[graph.nodes]]
name = "rank-options"
kind = "model"
routes = { revise = "revise-options", review = "human-review" }

[[graph.nodes]]
name = "revise-options"
kind = "revision"
next = "generate-options"
```

Stage IDs are configurable. Add, remove, or reorder specialist stages by changing
their declarations and edges. Models, prompts, tasks, allowed tools, context
projections, and budgets also come from config.


This source profile protects the plan, proposal, independent critic, decision,
and final human-review contracts. All specialists must run before the critic.
Invalid targets, skipped gates, and unbounded cycles are rejected.


The decider requests a revision with instructions and a supported objection or
explicit evidence gap. Revision retains the plan, returns previous contributions
as revision context, and runs a new proposal, reviews, critic, and decision.


`max_revision_rounds` accepts 0 to 2. At the limit, an unresolved request is shown
to the human with `revision_limit_reached`; it is not silently accepted.
Schema corrections and provider retries are not substantive revision rounds.


## Input contract

The system receives exactly two inputs. It needs no case file, manifest, question,
architecture, constraint list, weakness summary, or selected file list.


1. **CVE record.** Give a CVE ID or a saved raw JSON record. For an ID, the runner
   gets `https://cveawg.mitre.org/api/cve/<CVE-ID>` and saves the exact bytes as
   `cve-record.json` in the output directory.
2. **Repository folder.** Give the path of a source folder, for example a pre-fix
   checkout. The runner makes the file list itself.


The CVE record is not changed, filtered, or summarized. Every model stage receives
the full parsed record as `cve_record`. The only field that the code reads is
`cveMetadata.cveId`; a record without a valid ID is rejected before a model call.


The report keeps the full record and the SHA-256 hash of the exact input bytes.
Resume compares that hash. The configured record limit is 1 MiB by default.


**Historical trials.** A new CVE in real use has no published fix. A historical
record can contain fix references, fixed versions, and a fix statement.


Before a historical trial, the evaluator stores an edited copy of the record and
gives that file to `--cve`. The engine does not edit the record.


The edited record for this pilot is `cases\CVE-2026-111048\cve-record.json`.
These changes were made to the official record from 2026-11-11:

- `containers.cna.references` is removed. It had the advisory page, fix pull
  request, fix commit, and release links.
- The affected range `>= 0.1.0, < 0.8.9` is changed to `>= 0.1.0`.
- In the description, `From 0.1.0 until 0.8.9` is changed to `Since 0.1.0`, and
  the sentence `This issue is fixed in version 0.8.9.` is removed.


All other fields are unchanged, including the advisory ID in `source.advisory`.
A model can still recall a known fix from training data.


The runner scans the repository folder once, before a model call. It reads text
files only and keeps an in-memory copy. Later changes on disk have no effect.


The scan skips these entries and counts them in the report:

- hidden names, such as `.git` and `.env`, and Windows hidden entries;
- symbolic links, junctions, and other reparse points;
- names in `[repository].exclude_dirs`;
- files that are not UTF-8 text or contain NUL bytes;
- files larger than `max_file_bytes`;
- paths that are not portable relative paths.


The run fails when the text-file count exceeds `max_files` or the total text size
exceeds `max_total_bytes`. A repository root that is a link is rejected.
The scan never selects a file by name and never executes repository code.


```toml
[repository]
max_files = 20000
max_file_bytes = 8388608
max_total_bytes = 268435456
exclude_dirs = ["node_modules", "vendor"]
max_cve_record_bytes = 1048576
```


The file limit is 8 MiB so that large lockfiles stay searchable.

These are generic size and dependency-folder rules. They are not tuned to a case.


The output directory receives `manifest.json` with each path, size, and SHA-256.
The report records the manifest hash, the text-file count, and the skip counts.
Models receive only the file count and top-level entries; they list and search
for other files with tools.


Keep the fixing commit, the patch, and the rubric outside the repository folder.
The runner has no tool or configuration path to evaluator-only storage.


## Prepare a pre-fix folder

```powershell
python scripts\prepare_blinded_case.py --spec <private-spec.json> --destination <new-case-dir>
```

Keep the specification outside version control. It contains `repo`, `cve`,
`fix_commit`, `parent_commit`, `temporal_holdout`, and `expected`.


`temporal_holdout` requires ISO dates for `latest_agent_cutoff`,
`cve_published_on`, and `fix_public_on`.


The preparer checks dates and the sole fixing parent. It writes the complete
pre-fix checkout to `<new-case-dir>\repo` and removes its Git history and remote.
The withheld fix and provenance go to `<new-case-dir>\evaluator`.


It does not choose files, write a case file, or change source text.
Source links are stored as inert text. Submodules are rejected.
The destination must be new; existing data is not overwritten.


Any other folder also works. The preparer is only one way to get a pre-fix folder.


## Run a trial

```powershell
capstone trial --cve cases\CVE-2026-111048\cve-record.json --repo <repo-folder> --trial-config configs\trial-compact.toml --output <new-output-dir>
capstone trial --cve <CVE-ID> --repo <repo-folder> --trial-config configs\trial.toml --output <new-output-dir>
```


Use the first form for historical trials. The second form gets the current official
record and is for new CVEs that have no published fix.


### Optional: run in a container

Docker is optional. The local command above does the same work. The image holds
only the code, configs, and locked dependencies. It holds no key, case, or output.


Build it on a network that allows PyPI:

```powershell
docker build -t capstone .
```


Mount the inputs read-only and give the key as an environment variable:

```powershell
$env:CAPSTONE_MODEL_KEY = "<your key>"
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges `
  -e CAPSTONE_MODEL_KEY `
  -v "${PWD}\cases\CVE-2026-111048\cve-record.json:/input/cve.json:ro" `
  -v "<repo-folder>:/input/repo:ro" `
  -v "${PWD}\artifacts\runs:/output" `
  capstone trial --cve /input/cve.json --repo /input/repo `
  --trial-config configs/trial-free.toml --output /output/<new-run-name>
```


The container runs as user ID 10001. On Linux, that user must be able to write to
the output folder, or add `--user "$(id -u)"`. The container needs network access
only for the model provider and, for a CVE ID input, the CVE API.

For an inherited environment, set `PYTHONPATH` to this worktree's `src` directory.
Then use its Python interpreter with `-m capstone.cli` in place of `capstone`.

## Configuration and evidence

`configs\trial.toml` defines a sequence of seven model stages and a review interrupt.
Each stage maps a reusable output contract to a prompt, task, model, and tool allowlist.
Node names have no special role. The source must not supply configuration or prompts.


LangSmith tracing is disabled for this graph, even if it is enabled in the environment.
The API client does not use environment proxy settings or follow HTTP redirects.


The planner and decider use `openai/gpt-4.1`. The proposer and three specialists use
`openai/gpt-4.1-mini`. A fresh critic uses `openai/gpt-4o-mini`.
No model fallback is configured.


`configs\trial-compact.toml` records the lower-cost profile used for the completed
pilot. Its planner uses GPT-4.1; proposer, security, compatibility, and decider use
GPT-4.1-mini; operations and critic use GPT-4o-mini.


Neither profile has case-specific source windows, file lists, or option counts.
The proposer finds source with the tools. The schema accepts 2 to 8 options.


Context selection and summaries reduce repeated source text. The compact decider
sees review briefs, not source excerpts, and cannot use tools or invent quotes.
Its claims require explicit evidence gaps; full contributions remain in the report.


The `[evaluator]` table declares `google/gemini-3.1-flash-lite` for separate evaluation.
The runner does not call it. Its model must belong to a different provider family
from the runtime models.


An external evaluator can run only after the immutable report and expected rubric
are frozen. Keep the rubric, gold fix, fixing commit, and actual patch in evaluator-only
storage. The runtime has no tool or configuration path to read them.


The external evaluator declaration is recorded in the report, not sent to model stages.
Runtime budgets do not include a later external judge call.


Each model returns a `response` envelope containing a typed final object or tool request.
Every request uses provider-enforced JSON Schema with `strict: true`.
The code still checks the returned schema, citations, permissions, and budgets.
The only tools are `code.list_files`, `code.read_file`, and literal `code.search`.
The tools use an in-process FastMCP client. No shell, Git, browser, or network tool exists.


`code.list_files` returns 200 files per page, with line counts. It accepts an
optional `directory` and `offset`. `code.search` can restrict a search to one file or
one directory with `path`.
Each request states the remaining tool budget. When it reaches zero, the model
must give its final output with explicit evidence gaps rather than request more reads.
At zero reads, the provider receives a final-only JSON schema as well.
An unknown path, an out-of-range read, or an oversized read can be corrected within
the same budget. Traversal paths and malformed tool results still stop the run.


Each substantive field is a claim with `text`, `citations`, and `evidence_gaps`.
A citation contains `path`, `start_line`, `end_line`, and an exact nonempty `quote`.
Quotes must occur in the cited lines. Use LF between quoted lines.


The optional `normalize_citation_layout` accepts only an exact per-line text match
to the whole cited range after trimming line-edge whitespace and blank lines.
It restores the source layout and records both quotes.


It does not accept changed tokens, shortened ranges, ellipses, or repaired JSON.
It changes no proposed option or source text. Quote matching still does not prove
semantic support.


If evidence is absent, give an explicit evidence gap instead of inventing a fact.
Objections require citations. The critic can state `no_substantiated_flaw` with no objection.
The decider must rank every generated option once and address every objection once.


The critic and decider receive author-unattributed payloads, not contributor metadata.
Each stage starts a new conversation. Provenance remains in the evaluator trace.
The same raw CVE record is visible to the critic and decider.


This is not a repository-anonymous or fix-isolated trial. The raw CVE record can
identify the project, describe the fix, or cause a model to recall a known fix.
Source isolation cannot remove prior model knowledge.


## Budgets, failures, and output

Temperature is fixed at zero. Model calls, tool calls, tool turns, and output tokens
have hard limits. Dollar limits use configured per-token rates and conservative
request reservations. Those rates are not a verified billing quotation.


Each stage can make at most one schema correction, with bounded field-level feedback.
Timeouts, other HTTP errors, invalid output, and exhausted budgets stop the trial.
Completed outputs and redacted call records remain available after a failure.


Only explicit temporary in-flight HTTP 402 errors and HTTP 429 credit-verification
timeouts get the configured bounded delays. Other credit errors stop.
Each attempt counts against the model-call limit.


If HTTP 402 gives an exact smaller token allowance, one adjustment per request
can reserve 90% of it. The limit cannot exceed the configured maximum or fall
below `min_output_tokens`. The trace records the effective limit.


An adjusted limit is reused for that node. There is no model substitution,
credit purchase, or unlimited retry. A complete valid output is still required;
truncated output is not repaired or accepted.


Usage and charges for a failed provider request can be unknown.
The report does not count an unknown charge as a confirmed zero charge.


The output directory must be new and outside the repository folder.
`trace.jsonl` records redacted requests, results, usage, models, request IDs, and latency.
Provider errors retain safe codes and bounded, redacted structured messages.
Raw bodies, provider metadata, and exception messages are not recorded.


`report.json` freezes all completed outputs. Its `review` contains the generated options,
the decision, and the exact `recommendation_hash` used by the human-review interrupt.
The hash covers canonical UTF-8 JSON with sorted keys and compact separators.


`report.sha256` hashes the exact report bytes. Retain all first-run artifacts.
Freeze these files before an evaluator opens the held-out fix.


The normal stop is `awaiting_human_review`, not evaluated success.
`evaluation_success` and `security_proven` remain false. Valid citations do not prove
semantic support, compatibility, or security.


The source profile uses `InMemorySaver`; only JSON artifacts survive process exit.
Failed runs can resume validated completed stages and an eligible pending request.
This is not a persistent LangGraph checkpoint or human-approval resume.


```powershell
capstone trial --cve <same-record.json> --repo <same-repo-folder> --trial-config configs\trial.toml --output <new-output-dir> --resume-report <failed-report.json>
```

The report hash, CVE record hash, manifest hash, completed stage identities, prompts, tools,
contracts, and typed outputs are checked before reuse. No completed model stage
is called again merely to restore it.


Use `--restart-pending-node` only when deliberately changing an unprocessed pending
stage. It requires `--resume-report`. Prior reports and traces are never overwritten.
Resumed-run usage excludes old calls; it is not the whole-case billed cost.


The profile does not approve a recommendation, write to a production decision
register, apply a patch, execute subject code, or call the external judge.


## Requirements not demonstrated by this pilot

The instructor's persistent PostgreSQL/SQLite checkpoint requirement is not met here.
The existing engine's PostgreSQL path is unchanged. Durable JSON files do not replace
the required persistent graph checkpoints.


Cross-case memory is off for this frozen evaluation. No prior-case retrieval or memory
promotion occurs. The existing engine's memory features remain intact.


The source profile has a decider-driven revision loop. It does not demonstrate
separate contradictory-tool replanning or cross-case Reflexion lesson promotion.


This pilot does not demonstrate a RAG corpus or RAG evaluation, a 60+ case benchmark,
a 30-attack suite, 20-labelled-case judge calibration, or a full security suite.
It does not demonstrate baseline, ablation, or multi-run experiments.


These limits appear in `report.json`, including reports from input failures.
Local artifact writes are permitted; live production actions and writes are not.
