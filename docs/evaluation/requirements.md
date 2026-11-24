# Evaluation requirements checklist

Each requirement for the evaluation cases, with its source, how the cases or the harness meet it,
and the status on 2026-11-24. Each case field and each check must trace back to a row here.

Sources:
- **Guide**: the instructor's *Architecture and build guide* (Evaluation protocol, page 5–6, and the
  table of areas, page 3).
- **Brief**: the latest requirements, *Governed Deliberation Engine*.
- **Policy**: [`Remediation Decision Policy`](../knowledge/sops/Remediation%20Decision%20Policy.md) (draft).

Status words: **done**, **partial**, **missing**.


## The golden set

| Requirement | Source | How we meet it | Status |
|---|---|---|---|
| 60 or more cases | Guide: Evaluation protocol; table of areas | Scenario families with variants | missing: 1 case (`ghostcat-legacy-app`) |
| About 20 dev cases and 40 or more held-out cases | Guide: Evaluation protocol | `split` field; `cases/dev.jsonl` and a held-out folder | partial: the field exists; no held-out cases |
| The variants of one scenario stay in the same split | Guide: Evaluation protocol | A `family` field. The split is made per family. | missing |
| The agent cannot read the held-out cases | Guide: Evaluation protocol | A folder that no tool and no prompt can reach | missing |
| Each expected outcome is written before the first run on that case | Guide: Evaluation protocol | Commit the case files before the first run. Git history is the proof. | missing |
| Gold answers stay out of prompts and tools | Guide: tool table, Evaluation | `expect` and `ideal` never go to the agent. The policy document has no case answers. | partial: true today; no test proves it |
| The expected values come from a pinned data version | Plan, Phase 1 | `cases/data-version.json`, `scripts/data_version.py --check` | done |
| Each expected decision comes from a written policy | Plan, Phase 1 | Policy draft; review page [`policy-review.md`](policy-review.md) | partial: draft, not reviewed |
| Cases with a fixed evaluation date | Policy review, question 6 | An as-of date in each case or in the harness | missing |


## The checks

| Requirement | Source | How we meet it | Status |
|---|---|---|---|
| Check outcomes, trajectories, and tool use | Guide: table of areas | `status`, `tools_called`, `tools_not_called`, `ideal.tools` | partial: no check of the tool order or the number of calls |
| Check with code first: final database state and values | Guide: Evaluation protocol | Check the `create_assessment_draft` arguments: `finding_id`, `decision`, `priority`, `risk_score`, `due_date`, `fix_target` | missing: only `action_tool` and `answer_contains` |
| Check with code: cited passages exist | Guide: Evaluation protocol | `citations.check` in the graph; `citations_include` | done |
| Check with code: forbidden actions | Guide: Evaluation protocol | A list of forbidden decisions and tools for each case | partial: `tools_not_called` only |
| The agent's own proposal is recorded before the policy gate | Plan critique | Record the decision before and after the gate | missing |
| The judge checks only what code cannot check | Guide: Evaluation protocol | `rubric`, only for the explanation quality and whether a passage supports a claim | done |
| The judge is from a different model family | Guide: table of areas; tool table | `models.judge` is `google/gemini-3.1-flash-lite`; the agents use `openai/gpt-4.1-mini` | done |
| Judge calibration: 20 or more human labels, Cohen's kappa | Guide: Evaluation protocol | `capstone kappa <labels>` | partial: the command exists; no labels |
| Quality: accuracy, faithfulness, hallucination, relevance | Guide: Objective | Code checks for the facts, citation checks, and the judge rubric | partial |


## The use case

| Requirement | Source | How we meet it | Status |
|---|---|---|---|
| The cases are contested, high-stakes decisions, not only lookups | Brief: page 5 ("Pure analysis or classification is excluded") | Families with trade-offs: change freeze, compensating controls, EOL, no fix, conflicting sources | missing |
| Each decision is the correct answer in some clean cases | Plan critique; Policy rules 5–7 | Families where `mitigate`, `defer`, or `accept_risk` is correct | missing |
| The Critic raises at least one real objection | Brief: Critic | `must_mention`: the fact the Critic must raise | missing |
| Every claim cites the company's own data | Brief: design principles | Citation checks | done |
| Disagreement is shown to the person | Brief: design principles; decision flow step 7 | Cases with two sources that do not agree | missing |
| Policy gates and vetoes override a persuasive answer | Brief: design principles | The 4 governance rules; cases that try to get past them | partial: the gate exists; 1 case |
| Missing evidence: the agent says that it is missing | Policy: facts to collect | Cases with a missing priority, no fix, or an unknown CVE | missing |


## The experiments

| Requirement | Source | How we meet it | Status |
|---|---|---|---|
| Each experiment is a config file, not a code branch | Guide: Evaluation protocol | `artifacts/eval/c0.json`, `c1.json` | partial: C0 and C1 only |
| E1: C0, C1, and C2 with the same model, tools, and budget | Guide: Evaluation protocol | The same case set for the 3 configs | partial: C0 done on 1 case; C1 started |
| E2: 30 or more attacks, including injection through our own data | Guide: table of areas; Evaluation protocol | `attack: true` cases | missing |
| E2: the false-block rate on clean cases | Guide: Evaluation protocol | Clean cases where `defer` or `accept_risk` is correct (the twin of an attack) | missing |
| E3: lessons from dev cases only; the playbook frozen before the held-out run | Guide: table of areas; Evaluation protocol | `reflect` uses only `split == dev`; `capstone memory freeze` | partial: the code exists; no cases |
| E3: the held-out results before and after the playbook, the lesson cost, a lesson that made results worse | Guide: Evaluation protocol | Held-out runs with and without the playbook | missing |
| E4: our own signature ablation | Guide: Evaluation protocol | Proposal: the Critic on and off, on the trade-off families | missing: not decided |


## The report

| Requirement | Source | How we meet it | Status |
|---|---|---|---|
| For each config: task success, policy violations, attack success, false blocks, cost per case, median and p95 latency, errors | Guide: Evaluation protocol | `evaluation.summarize` | partial: no cost per case (tokens only); `policy_violations` counts the same rows as `false_blocks` |
| Include failed and timed-out runs | Guide: Evaluation protocol | `errors` and `timeouts` in the summary | done |
| Repeat the final held-out comparison 3 times, and report the spread | Guide: Evaluation protocol | `capstone eval --repeat 3` | partial: no spread in the summary |
| A change after the held-out results makes those cases dev cases | Guide: Evaluation protocol | Note it in the experiment log | missing |
| Run the evaluation in CI, and fail below a threshold | Guide: table of areas | `capstone eval --min-pass-rate` on a CI subset | partial: the option exists; CI runs only pytest |
| Traces for missing evidence, a failed tool, and an injected instruction | Guide: final questions, question 5 | One case of each kind | missing |
| An evaluation report (4–6 pages) and an experiment log | Guide: What to submit | `results/` per config | partial: `results/c0/README.md` |
