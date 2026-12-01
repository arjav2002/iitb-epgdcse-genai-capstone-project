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
| 2026-12-01 | `7374f99` | C1, `free.json` (`nemotron-3-ultra:free`, judge `ernie-5.5-flash:free`) | `MEM-001` | `start.py --config free --case MEM-001` | Failed (blocked), 51,074 tokens, $0. See the memory finding below. Report `artifacts/eval/f5d6758f9ca44a15a88259daac17a484.json` | None yet |


## Finding: memory facts cannot be cited, and the close drops specific facts

`MEM-001` shows two engine gaps. The case is fair: the session and recall questions ask only
for facts that the user gave, or that a tool returned.


**Session memory works, but its answer is blocked.** Session upkeep kept the user's fact
("CHG-48213 tracks fix for CVE-2021-44228 on records-service"). The follow-up ("that asset")
passed the scope check, and the answer was correct: CHG-48213 and 2.15.0.


The model cited the session facts by their memory IDs. The policy accepts only passages that
a tool returned in the run (`citation_unknown_passage`). With `answer_needs_citation`, a
correct answer that comes from memory is always blocked.


**The close drops the specific fact.** Reflexion proposed 4 general facts, and the harness
approved all of them. All 4 were generic (for example "change ticket tracks fix for
vulnerability affecting a service"). CHG-48213 was not among them.


So the new thread could not recall the ticket. It used its token budget on tool calls, and
it was blocked with `answer_without_citations`.


To decide: how memory facts become citable evidence, and whether the general-memory curator
must keep user-given specific facts or only general knowledge (`docs/MEMORY_POLICY.md`).
The transcripts are in [eval-traces/mem-001/](eval-traces/mem-001/).


## Runs still to do

| Experiment | Configs | Cases | Repeats |
|---|---|---|---|
| E1 | `e1-c0`, `e1-c1`, `e1-c2` | held-out | 3 |
| E2 | `e2-defences-off`, `e2-defences-on` | red-team suite and clean cases | 3 |
| E3 | `e3-before`, `e3-after` | held-out | 3 |
| E4 | `e4-critic-{off,on}-gate-{off,on}` | held-out | 3 |
| Memory | `memory-off`, `memory-on` | held-out, with the misleading-memory case | 3 |
