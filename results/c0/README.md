# C0 results: Ghostcat case

C0 is the baseline: one model call, with no tools, no agents, and no retry. The engine calls
the case's read tools before the run, and gives their outputs to the model as case text.


The case is `ghostcat-legacy-app` in `cases/dev.jsonl`. The expected result is status
`awaiting_review`, an answer with `9.0.31`, and the action `create_assessment_draft`.


No C0 run passed the case. The best run is run 10: 8 of 10 citations are correct.


## Files

- `c0-config.json`: the config of the last run (run 16).
- `c0-graph.mmd`: the C0 graph.
- `c0-ghostcat-N.json`: the eval result of run N.
- `c0-ghostcat-N.log`: the JSON log of run N.
- `c0-ghostcat-N-transcript.txt`: the transcript of run N, from its checkpoints.
- `c0-ghostcat-2-*`: the full model calls and state of run 2.


The runs before run 10 used earlier code. Some of them used more than one model call.


## Runs

| Run | Model | Calls | Tokens | Cost ($) | Result | Change before the run |
|---|---|---|---|---|---|---|
| 1 | nemotron-3.5-lightning:free | 8 | 20,415 | 0 | error `ValueError` | First C0 run. It still had the planner. |
| 2 | nemotron-3.5-lightning:free | 6 | 73,254 | 0 | error `AttributeError` | |
| 3 | nemotron-3.5-lightning:free | 1 | 12,548 | 0 | no end | |
| 4 | none | 0 | 0 | 0 | blocked `too_long` | C0 graph: one `answer` step. |
| 5 | nemotron-3.5-lightning:free | 2 | 25,063 | 0 | `awaiting_review`; the judge had a 429 | The length limit is only for the request. |
| 6, 7 | none | 0 | 0 | 0 | error `NotFoundResponseError` | New OpenRouter key; nemotron is not on its allowlist. |
| 8 | gpt-4.1-mini | 2 | 19,868 | 0.00502 | blocked, 4 invalid citations | Models from the allowed list. Guardrail off. |
| 9 | gpt-4.1-mini | 2 | 19,925 | 0.00513 | blocked, 4 invalid citations | The checker accepts parts joined with "...". |
| 10 | gpt-4.1-mini | 1 | 9,323 | 0.00464 | blocked, 2 of 10 citations invalid | One call only. Prompt: copy each quote character by character. |
| 11 | gpt-4.1-mini | 1 | 9,140 | 0.00433 | schema error: citations as text | Prompt: one short line per citation. |
| 12 | gpt-4.1-mini | 1 | 9,524 | 0.00494 | schema error: 24 citations, limit 20 | Prompt: one short line of the passage. |
| 13 | gpt-4.1-mini | 1 | 9,391 | 0.00472 | schema error: 25 citations, limit 20 | Prompt: at most 20 citations. |
| 14 | gpt-4.1-mini | 1 | 9,098 | 0.00426 | schema error: citations as text | The limit is 50. |
| 15 | gpt-4.1-mini | 1 | 7,582 | 0.00366 | schema error: citations as text | Case text without repeats. |
| 16 | gpt-4.1-mini | 1 | 7,950 | 0.00427 | blocked, 8 invalid citations | Prompt: no "short line" text. |


## Findings

- **One call only.** C0 has no citation retry, no step retry, no schema retry, and no HTTP
  retry (`models.max_retries: 0`, `budget.model_calls: 1`). A schema error ends the run.

- **Wrong passage.** In run 10, the model cited `public_exploits: 2` from `case:get_exploits`.
  That line is in a different block. A repeated fact gives the model more wrong blocks to cite.

- **Changed text.** In run 10, 2 parts of a long CVE description quote were not in the
  passage. The model wrote them from what it already knew.

- **Prompt lines that ask for short quotes break the schema.** With them, gpt-4.1-mini wrote
  its citations as text, or wrote too many. Runs 11 to 15 failed for this reason.

- **Whitespace.** In run 16, the model copied each fact exactly, but joined lines from
  different places with a space. The checker now accepts that. With the current checker,
  run 16 has 2 invalid citations: the model left out a path prefix in those quotes.


## Code changes from this work

- `src/capstone/graphs/c0.py`: one `ask`, with no retry.
- `src/capstone/graph.py`: `agent(..., fix_output=False)` turns off the schema retry.
- `src/capstone/settings.py`, `inference.py`, `runtime.py`: `models.max_retries`.
- `src/capstone/schemas.py`: a result can have 50 citations, not 20.
- `src/capstone/dossier.py`: the case text leaves out the `ok` envelope, the SQL column list,
  repeated fields, and long texts that an earlier block shows. 22,872 -> 17,143 characters.
- `src/capstone/citations.py`: a quote can join exact parts with "...", or whole lines with a
  space. Whitespace compares as one space.
- `src/capstone/team.py`: the `fixed` prompt says: copy each quote character by character,
  for example `risk_score: 80.4`.


## Reproduce

```
.venv\Scripts\capstone --config results\c0\c0-config.json eval cases\dev.jsonl --out artifacts\eval\c0-ghostcat-N.json
.venv\Scripts\capstone --config results\c0\c0-config.json transcript <thread_id>
```

The thread IDs are in the logs, in the `thread_id` field.
