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


## Runs still to do

| Experiment | Configs | Cases | Repeats |
|---|---|---|---|
| E1 | `e1-c0`, `e1-c1`, `e1-c2` | held-out | 3 |
| E2 | `e2-defences-off`, `e2-defences-on` | red-team suite and clean cases | 3 |
| E3 | `e3-before`, `e3-after` | held-out | 3 |
| E4 | `e4-critic-{off,on}-gate-{off,on}` | held-out | 3 |
| Memory | `memory-off`, `memory-on` | held-out, with the misleading-memory case | 3 |
