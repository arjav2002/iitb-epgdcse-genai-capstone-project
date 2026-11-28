# DET-001 on C1 (single agent)

Runs of case DET-001 ("key facts for CVE-2021-44228") on the C1 graph, with the code at
`3c73995`. Each folder has the config, the eval report, and the INFO log of the last run.


Command: `capstone --config <config.json> --log-level INFO eval case.jsonl --repeat 3`.


| Model | Judge | Result | Tokens per run |
|---|---|---|---|
| `openai/gpt-4.1-mini` | `google/gemini-3.1-flash-lite` | 2 passed; run 3 stopped with `PaymentRequiredResponseError` (no credits) | 7.1k |
| `nvidia/nemotron-3-ultra-550b-a55b:free` | `baidu/ernie-5.5-flash-preview:free` | 3 of 3 passed (6 of 6 over two sets) | 9.1k to 9.3k |
| `qwen3:8b` (local llama-server) | `google/gemini-3.1-flash-lite` | failed: the budget stopped the run after a citation retry (an earlier run gave no facts in its answer) | 14.5k |


All passing runs took the ideal path: `load_skill(cve_intel)`, then `get_cve(summary)` and
`score_risk` in one step, then `Result`.


Known gap: the gpt-4.1-mini answers say "1 affected asset" and do not name
`records-service`. The judge passed them, but it failed the same gap in earlier runs.


qwen3:8b joins several fields into one quote, and it loads skills that it does not need. This
uses the budget that the citation retry needs.
