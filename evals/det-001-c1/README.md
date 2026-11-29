# DET-001 on C1 (single agent)

Runs of case DET-001 ("key facts for CVE-2021-44228") on the C1 graph, with the code at
`3c73995`. Each folder has the config, the eval report, and the INFO log of the last run.


Command: `capstone --config <config.json> --log-level INFO eval case.jsonl --repeat 3`.


| Model | Judge | Result | Tokens per run |
|---|---|---|---|
| `openai/gpt-4.1-mini` | `google/gemini-3.1-flash-lite` | 2 passed; run 3 stopped with `PaymentRequiredResponseError` (no credits) | 7.1k |
| `nvidia/nemotron-3-ultra-550b-a55b:free` | `baidu/ernie-5.5-flash-preview:free` | 3 of 3 passed (6 of 6 over two sets) | 9.1k to 9.3k |
| `qwen3:8b` (local llama-server) | `google/gemini-3.1-flash-lite` | failed: the budget stopped the run after a citation retry (an earlier run gave no facts in its answer) | 14.5k |
| `qwen3:8b` (local Ollama, `run_tokens` 24000, later code) | `qwen3:8b` | failed by the judge only: the answer is complete and cited, but it leaves out the SSVC values | 16.5k |
| `qwen3:8b` (local Ollama, `run_tokens` 24000, decision-brief prompt) | `qwen3:8b` | passed: every rubric fact, with no citation retry | 12.2k |
| `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free` | `baidu/ernie-5.5-flash-preview:free` | failed: with `run_tokens` 14000, the final-call gate came after `get_cve` only, and it answered "Not answerable" | 9.3k to 9.6k |
| `liquid/lfm-3-1.7b:free` | `baidu/ernie-5.5-flash-preview:free` | failed: run 1 called 10 tools and stopped; run 2 answered `{}` | 7.7k to 8.9k |


All passing runs took the ideal path: `load_skill(cve_intel)`, then `get_cve(summary)` and
`score_risk` in one step, then `Result`.


Known gap: the gpt-4.1-mini answers say "1 affected asset" and do not name
`records-service`. The judge passed them, but it failed the same gap in earlier runs.


qwen3:8b joins several fields into one quote, and it loads skills that it does not need. This
uses the budget that the citation retry needs.


Small models, after two fixes (the `qwen3-8b-ollama` folder):

- A quote can now join whole fields of one JSON reply (`risk_score: 90.0, priority: P1`). Each
  part must be a whole field, or 20 or more characters of one text value.
- Ollama does not enforce `tool_choice`, so qwen wrote `Result` and its JSON as text. The local
  chat model now reads that text as the tool call, but only when the request forced a tool call.

With these fixes, qwen3:8b recalled every fact except SSVC, and it named `records-service`. The
nemotron-nano and lfm runs came before these fixes, and their reasoning tokens used the 14000
budget after two calls. The free daily quota (50 requests) stopped more runs.


The rubrics of all cases expect an analyst decision brief, but the requests do not say so. The
CVE module prompt (`BRIEF` in `modules/cve_intelligence/team.py`) now says it for C0, C1, and C2.
After this change, qwen3:8b passed (the `qwen3-8b-ollama-brief` folder, report only). The cases
are split `static`, and we tuned the prompt on them. Treat them as dev cases, and add held-out
cases for the final numbers.
