# Fix-withheld recommendation trial

This command runs a separate experiment. It does not change the existing engine.
It does not read `.env`. Set `CAPSTONE_MODEL_KEY` in the process environment.


This single-case pilot does not meet all assessed capstone requirements.
It follows the configured runtime model mapping, but it does not claim full
instructor compliance.


## Current live pilot status

The selected case is FOSSBilling support-note stored XSS, `CVE-2026-111048`.
Its financial-software purpose is public; no actual bank deployment is claimed.
The source fix and public disclosure are from October 2026.


All earlier live attempts are retained locally. The first six exposed source-read
limits, malformed output, and an HTTP 402 response.
The same failed planner request later succeeded unchanged.


No valid complete proposal, critic output, decider output, external judge result,
or human approval was produced. Do not report the case as a successful graph run
or a successful security evaluation.


HTTP 402 did not prove that the account had no usable credit. Later diagnostics
identified oversized output-token reservations and temporary in-flight reservation
conflicts. The original account-empty diagnosis was not established.


The runner now uses strict response schemas, smaller output limits, bounded
reservation handling, source line counts, and correction of safe local read errors.
No full live-run success is claimed until a frozen report reaches human review.


The latest retained attempt, `instructor-12`, stopped when the provider's allowed
token count was below the proposal stage's configured completion floor.
The live trial is paused, not complete.


No credit was purchased and no model was substituted. Raw traces, frozen reports,
the source snapshot, and evaluator-only material stay under ignored `artifacts`.
They are not part of this source change.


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


Only HTTP 402 with an explicit instruction to wait for in-flight reservations
gets the configured bounded delays. Other credit errors do not get those retries.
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


The graph uses `InMemorySaver`; only the JSON artifacts survive process exit.
This experiment does not resume or approve a recommendation. It does not write
to a production decision register, apply a patch, or run a held-out evaluation.


## Requirements not demonstrated by this pilot

The instructor's persistent PostgreSQL/SQLite checkpoint requirement is not met here.
The existing engine's PostgreSQL path is unchanged. Durable JSON files do not replace
the required persistent graph checkpoints.


Cross-case memory is off for this frozen evaluation. No prior-case retrieval or memory
promotion occurs. The existing engine's memory features remain intact.


This pilot does not demonstrate a RAG corpus or RAG evaluation, a 60+ case benchmark,
a 30-attack suite, 20-labelled-case judge calibration, or a full security suite.
It does not demonstrate baseline, ablation, or multi-run experiments.


These limits appear in `report.json`, including reports from input failures.
Local artifact writes are permitted; live production actions and writes are not.
