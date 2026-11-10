# Fix-withheld recommendation trial

Evaluation calls the main engine once. The engine executes the configured source
profile and returns a typed result. It does not read `.env`; set
`CAPSTONE_MODEL_KEY` in the process environment.


This single-case pilot does not meet all assessed capstone requirements.
It follows the configured runtime model mapping, but it does not claim full
instructor compliance.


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


## One engine entry point

```python
from pathlib import Path
from capstone.core.runtime import run_case

result = await run_case(
    input_dir=Path("prepared-case") / "input",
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
Evaluator -> run_case(input, config, output)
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


## Prepare a public case

```powershell
python scripts\prepare_blinded_case.py --spec <private-spec.json> --destination <new-case-dir>
```

Keep the specification outside version control. It contains `repo`, `cve`,
`fix_commit`, `parent_commit`, `license_path`, `files`, `case`, and `expected`.
Each file maps an `original` path to an `anonymous` evidence path.


The legacy `anonymous` field can retain the original path. No identity masking
is required. Optional `identity_tokens` must not change security-relevant code.
The supplied `case` follows the input contract below.


`temporal_holdout` requires ISO dates for `latest_agent_cutoff`,
`cve_published_on`, and `fix_public_on`. Include the supporting documentation
and public-fix evidence in that object.


The preparer checks dates and the sole fixing parent, retains the licence and
fix under `evaluator`, and removes the new clone's Git history and remote.
It exposes 1 to 16 selected files of at most 100 KB each under `input`.


Unrelated source links are stored as inert text and recorded in provenance.
Selected evidence cannot be a link. Cases with submodules are rejected.
The destination must be new; existing data is not overwritten.


## Run a trial

```powershell
capstone trial --input <input-dir> --trial-config configs\trial.toml --output <new-output-dir>
```

For an inherited environment, set `PYTHONPATH` to this worktree's `src` directory.
Then use its Python interpreter with `-m capstone.cli` in place of `capstone`.


## Input contract

The input directory must contain `case.json`, `manifest.json`, and `source`.
Do not put evaluator material in `source`. It is never required by the runner.
Use UTF-8 without a BOM. Extra JSON fields are rejected.


`case.json` accepts the shape below. Include the supplied public CVE information.
Do not include the fixing commit, actual patch, fixed-version or solution text,
or evaluator rubric. The question and summary each have a 12,000-character limit.


```json
{
  "case_id": "single-trial",
  "question": "Compare remediation options for the supplied weakness.",
  "architecture": ["Describe the architecture."],
  "constraints": ["Recommendations only. Do not execute code."],
  "weakness_summary": "Describe the weakness without the later fix.",
  "vulnerability": {
    "id": "CVE-2099-12345",
    "publication_date": "2099-01-02",
    "description": "A synthetic public vulnerability description.",
    "cwes": ["CWE-20"],
    "severity": "High",
    "affected_versions": ["1.0 through 1.2"]
  }
}
```

The CVE values above are synthetic examples, not facts about a selected case.
`vulnerability` is optional for compatibility. If present, `id` is required.
Other fields can be omitted or set to `null`; do not invent missing values.


The identifier must use `CVE-YYYY-NNNN` form, with 4 to 19 digits after the year.
The publication date uses `YYYY-MM-DD`. The description has a 12,000-character limit.
Severity is the supplied text, with at most 120 characters.


`cwes` can list at most 30 `CWE-<number>` identifiers. `affected_versions` can list
at most 30 supplied strings, each with at most 2,000 characters. These are affected
versions, not fixed versions or remediation instructions.


Every model stage receives the same CVE metadata in its case context.
The report keeps the supplied identifier and public description. No CVE redaction occurs.


The case ID has at most 120 characters. Each array has at most 30 entries.
Architecture and constraint entries have at most 2,000 characters.
The complete case file, including CVE metadata, is at most 96 KiB.


`manifest.json` has this exact shape. Supply the actual byte size and SHA-256 hash.
Hash the exact UTF-8 bytes that you put in `source`.


```json
{
  "files": [
    {
      "path": "src/module.py",
      "size_bytes": 123,
      "sha256": "<64 lowercase hexadecimal characters>"
    }
  ]
}
```

Manifest paths use `/`, including on Windows. The corresponding disk path is
`<input-dir>\source\src\module.py`. Tool responses contain only relative paths.


The manifest can list 1 to 100 files. Each file is at most 256 KiB.
The full corpus is at most 2 MiB. The manifest file is at most 64 KiB.


Absolute paths, traversal, hidden path components, links, and junctions are rejected.
All listed files are checked before a model call. The tools then use an in-memory copy.
Files outside the manifest cannot be read. Subject code is never executed.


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


The compact profile has case-specific shared source windows. They are read once
through MCP and reused. Change or remove these windows for another case; the
reference profile has no FOSSBilling-specific prefetch.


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


`code.search` can restrict a literal search to one manifest-listed `path`.
Each request states the remaining tool budget. When it reaches zero, the model
must give its final output with explicit evidence gaps rather than request more reads.
At zero reads, the provider receives a final-only JSON schema as well.
The initial context and file listing include source line counts.
An out-of-range or oversized local read can be corrected within the same budget.
Forbidden paths and malformed tool results still stop the run.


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
The same public CVE information is visible to the critic and decider.


This is a fix-withheld trial, not a repository-anonymous trial.
A CVE can identify the project or cause a model to recall a known fix.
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


The output directory must be new and outside the input directory.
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
capstone trial --input <input-dir> --trial-config configs\trial.toml --output <new-output-dir> --resume-report <failed-report.json>
```

The report hash, case, manifest, completed stage identities, prompts, tools,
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
