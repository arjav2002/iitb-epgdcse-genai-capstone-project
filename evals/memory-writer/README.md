# Memory writer evidence

Raw evidence for "The memory writer" finding in
[docs/EXPERIMENT_LOG.md](../../docs/EXPERIMENT_LOG.md).


The `*.jsonl` files are HTTP captures of model calls. Each line holds the request body and the
response. They do not hold headers or keys.


| File | Run | What it shows |
|---|---|---|
| `real.jsonl` | `gpt-4.1-nano` replay of one `MEM-001` turn 2 upkeep call | The bad PatchDoc edits, including "must be upgraded" written as "has been upgraded" |
| `mini.jsonl`, `mini-run.log` | `gpt-4.1-mini`, thread `eval-MEM-001-98f9cc9f` | One upkeep reply with 163 PatchDoc calls, then the trustcall repair calls. Stopped by hand |
| `upkeep-mini.jsonl` | `gpt-4.1-mini` replay of the same upkeep call | The same upkeep with the mini writer |
| `mini2.jsonl`, `mini2-run.log` | `gpt-4.1-mini` agent, `gpt-4.1-nano` judge, thread `eval-MEM-001-007f8e8c` | Run after the change to one trustcall attempt |
| `mini3.jsonl`, `mini3-run.log` | `gpt-4.1-mini`, thread `eval-MEM-001-007f8e8c` | Session passed with 3 clean upkeeps. Memory-only and recall blocked |
| `paid-run.log` | thread `eval-MEM-001-f43d29a6` | Earlier paid run. Repeated `get_asset_software` calls, then the citation retry was skipped because the budget was spent |
| `paid-run2.log` | thread `eval-MEM-001-f906cd6f` | Earlier paid run that stopped at the 50,000 token run budget |


The transcripts of these threads are in [docs/eval-traces/mem-001/](../../docs/eval-traces/mem-001/).
