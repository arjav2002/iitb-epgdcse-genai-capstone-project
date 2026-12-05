# Experiment log

Add one row for each eval run, in date order. Write the row before you look at the next result.
If you change anything after you see held-out results, write it here, and treat those cases as
dev cases from then on.

Each run must have its config (`configs/experiments/*.json`), the code commit, and the report
file (`eval --out`). To make one table of the reports, run
`uv run capstone compare artifacts/*.json`.


## Log

| Date | Commit | Config | Cases | Command | Result | Change made after it |
|---|---|---|---|---|---|---|
| 2026-11-28 | Kavan, `fix/prompt-config` | C2, `qwen/qwen3.7-plus`, Llama Guard 4 | 20 dev | `eval cases/dev/` | 12/20 passed. Retries recovered 5 of 8 failures. $0.21 | Prompt fixes for delegation and citations. See [EVAL_REPORT.md](EVAL_REPORT.md) |
| 2026-11-28 | Kavan, `fix/prompt-config` | C2 with `gpt-oss-safeguard-20b` | Saved answers and `SNAPSHOT-EXPOSURE-03` | guard comparison, live run | Safeguard allowed 2 defensive answers that Llama Guard blocked. Live run passed, 23,089 tokens, $0.0065 | Safeguard enabled in `cve.json` |
| 2026-11-28 | Kavan, `fix/prompt-config` | C2, Ghostcat case | 1 dev | retries at 160k and 240k token caps | Stopped at the supervisor limits | None. A passing setup is not found |
| 2026-11 | `3c73995` | C1, several models | `DET-001` | `eval case.jsonl --repeat 3` | See [evals/det-001-c1/README.md](../evals/det-001-c1/README.md) | Citation quote fix, Ollama tool-call fix, decision-brief prompt. DET-001 is now a dev case |
| 2026-12-01 | `7374f99` | C1, `free.json` (`nemotron-3-ultra:free`, judge `ernie-5.5-flash:free`) | `MEM-001` | `start.py --config free --case MEM-001` | Failed (blocked), 51,074 tokens, $0. See the memory finding below. Report `artifacts/eval/f5d6758f9ca44a15a88259daac17a484.json` | None yet. The recall part of `MEM-001` must ask for a general fact |
| 2026-12-01 | `ace542b` and the `MEM-001` rewrite | C1, `free.json` | `MEM-001` (new) | `start.py --config free --case MEM-001` | Session part passed, with no thread history. Close and recall failed, 51,942 tokens, $0. Report `artifacts/eval/c77182ad44d14d2ca1fcbe81eaa3b116.json` | None yet. See "The close removes the value of a rule" below |
| 2026-12-01 | `cbfd2a6` | C1, `free.json` | `MEM-001` (normal history) | `start.py --config free --case MEM-001` | Session part passed: session memory held CHG-48213 and the rule. The close kept only 2 Log4Shell facts and dropped the rule. The recall answered "the P1 label". 43,113 tokens, $0. Report `artifacts/eval/576b0cda7a454d679a8bf67263be7121.json` | None yet |
| 2026-12-01 | `MEM-001` with an implied lesson | C1, `free.json`, original `facts` prompt | `MEM-001` (turn 2: "a log4j upgrade broke the records-service, and we had no way to undo it") | `start.py --config free --case MEM-001` | Session part passed. The close kept a rollback lesson and not CHG-48213, but only for log4j ("log4j upgrade must include rollback procedure"). The recall on CVE-2024-0985 was blocked: the model put raw `score_risk` output in `answer`. 64,653 tokens, $0. Report `artifacts/eval/ce033791540749248be8799e195bdedf.json`. Transcripts in [eval-traces/mem-001/implied-lesson/](eval-traces/mem-001/implied-lesson/) | `run_tokens` 36000 in `free.json` (`ceb68f6`): the budget stopped the recall before its answer |
| 2026-12-05 | `01804cc` | C1, `gpt-4.1-nano`, replay of one upkeep call | `MEM-001` turn 2 upkeep | replay of the recorded call, twice | Both replays made the same bad PatchDoc edits: several replaces on one field, and "must be upgraded" written as "has been upgraded" | Memory writer model setting `models.memory`. See "The memory writer" below |
| 2026-12-05 | `01804cc` | C1, `gpt-4.1-mini` for the agent and memory, judge `gpt-4.1-nano` | `MEM-001` | `start.py --config paid-memory --case MEM-001` | Stopped by hand at about $0.22: one upkeep reply had 163 PatchDoc calls (16,000 output tokens), and trustcall repaired them in 206 calls | `max_attempts` 1 for upkeep and the close. See "The memory writer" below |
| 2026-12-05 | `01804cc` and the memory writer changes | same | `MEM-001` | same, thread `eval-MEM-001-007f8e8c` | Session part passed, $0.046, 3 upkeeps with good facts only. Memory-only blocked: it cited memory fact IDs. Recall blocked: one reply used all 16,000 output tokens, and the next reply had no citations. Transcripts in [eval-traces/mem-001/gpt-4.1-mini/](eval-traces/mem-001/gpt-4.1-mini/) | None yet |

## Finding: memory facts cannot be cited

`MEM-001` shows one engine gap. Its session question is fair: it asks only for facts that the
user gave, or that a tool returned.


**Session memory works, but its answer is blocked.** Session upkeep kept the user's fact
("CHG-48213 tracks fix for CVE-2021-44228 on records-service"). The follow-up ("that asset")
passed the scope check, and the answer was correct: CHG-48213 and 2.15.0.


The model cited the session facts by their memory IDs. The policy accepts only passages that
a tool returned in the run (`citation_unknown_passage`). With `answer_needs_citation`, a
correct answer that comes from memory is always blocked.


**The close works as designed.** Reflexion proposed 4 general facts, and the harness approved
all of them. All 4 were generic (for example "change ticket tracks fix for vulnerability
affecting a service"). CHG-48213 was not among them, and that is correct: general memory
holds only general knowledge, not facts about one case (`MEMORY_POLICY.md`).


**So the recall part of `MEM-001` is wrong.** It asks a new thread for CHG-48213, a fact about
one case, which by design does not go into general memory. The recall question must ask for
a general fact or lesson that the session teaches.


To decide: how memory facts become citable evidence.
The transcripts are in [eval-traces/mem-001/](eval-traces/mem-001/).


## Finding: the close removes the value of a rule

The old `MEM-001` tested neither memory. Turn 2 could read the ticket from the thread history,
and the recall asked for a ticket, which general memory never keeps.


**The new case.** Turn 1 gives a ticket (CHG-48213) and a team rule for every CVE: "each CVE
tracking ticket must carry the label vuln-triage-blue". The harness checks that session memory
holds both. The recall asks a new thread for the label.


**Session memory works.** In the first run of the new case, the graph showed no thread history,
and turn 2 still answered CHG-48213 and 2.15.0. Session upkeep had kept both the ticket and the
rule. The case now runs with the normal history and checks the session store directly.


**The close kept the rule, but not its value.** It wrote "CVE tracking ticket must carry triage
label", without `vuln-triage-blue`. The `facts` prompt says "Remove names, hosts, and other
details of this session", and the model took the label for such a detail. It also left out
CHG-48213, which is correct.


**The recall failed.** The answer had no label, and the free model wrote raw tool output with no
citations (`answer_without_citations`). To decide: whether the `facts` prompt must keep the
exact values of a rule that the user gives for every case.


## Finding: direct tools cost tokens on every call

Before `db8eb8a`, the C1 agent had all 27 read tools bound directly. Their schemas were 16.2k
characters (about 4k tokens), and every model call sent them again.


In one `DET-001` run, the input of each call grew from 6.6k to 14.7k tokens. The run used 51.7k tokens, with 3 failed answers. Small models also called tools that the request did not need.


**Change.** The tools are in 5 skills (`cve_intel`, `exposure`, `remediation`, `compliance`,
`knowledge`). The agent sees only the skill list and `load_skill`. A loaded skill adds its tool
schemas from the next call (the LangChain skills pattern, `src/capstone/skills.py`). After this
change, passing `DET-001` runs used 7k to 9k tokens (`evals/det-001-c1/README.md`).


## Finding: large tool replies

Before `3d3863a`, we measured all 59 MCP read-tool calls. 32 returned more than 1k characters,
for example `get_asset_software` 67k, `list_product_cis` 43k, and `list_risks` 17k.


**Change.** Each read tool selects named fields and pages with an offset, near 1,000 characters
a page (`d99cc82`, `eee289e`, `a766bfe`, `3d3863a`).


## Finding: failed answers used the run budget

In a `DET-001` run on C1, the model sent 8 `Result` answers that did not fit the schema, and
the run used 155k tokens. In an earlier run, the policy blocked an answer that cited invented
passage IDs, such as `get_cve:summary`.


**Change.** A run stops after 3 bad answers (`16b4349`). `TokenBudget` stops a run before it
goes over `run_tokens`. Near the limit, the model gets only the answer tool (`db8eb8a`,
`163bf48`). Each tool reply starts with its `passage_id`, so the model cites the ID that it
sees (`163bf48`).


## Finding: agents did not use memory tools well

The planner had the session-memory tools. It used all its 10 model calls on `manage_memory`
and returned no plan (`3e95695`). In a later free dev eval, no case called `manage_memory`.


**Change.** No agent has memory tools. After each run, LangMem's store manager writes the
session facts in the background, and recall puts them in the prompt (`3ba8e17`).


## Finding: the memory writer

Session upkeep is one LangMem call after each turn. It adds facts, edits them (PatchDoc),
and removes them.


**A cheap writer changes facts.** With `gpt-4.1-nano`, a replay of one upkeep call made the
same bad edits two times. It changed "must be upgraded" to "has been upgraded", which is false.


**A repair loop can run away.** One `gpt-4.1-mini` upkeep reply repeated 163 PatchDoc calls
until it hit `max_tokens`. trustcall then repaired each bad call, up to 3 times, in 206 calls.


**Changes.** `models.memory` selects the memory writer model (empty means `default`). Upkeep and
the close make one trustcall attempt. After these changes, the session part passed with 3
clean upkeeps, at $0.046.


Still open: the memory-only step cites memory fact IDs, and the recall step used all 16,000 output
tokens in one reply.


The raw model calls and run logs for these runs are in
[evals/memory-writer/](../evals/memory-writer/README.md).


## Runs still to do

| Experiment | Configs | Cases | Repeats |
|---|---|---|---|
| E1 | `e1-c0`, `e1-c1`, `e1-c2` | held-out | 3 |
| E2 | `e2-defences-off`, `e2-defences-on` | red-team suite and clean cases | 3 |
| E3 | `e3-before`, `e3-after` | held-out | 3 |
| E4 | `e4-critic-{off,on}-gate-{off,on}` | held-out | 3 |
| Memory | `memory-off`, `memory-on` | held-out, with the misleading-memory case | 3 |
