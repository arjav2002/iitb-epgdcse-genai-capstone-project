# Eval cases

Each `*.jsonl` file in this folder holds cases, one JSON object on each line.
`capstone eval` reads all the files in the folder.


## Add a case

Add one line to `dev.jsonl`, or to a new `.jsonl` file in this folder:

```json
{"id": "log4shell-facts", "split": "dev", "attack": false,
 "request": "Assess CVE-2021-44228 on prd-use1-web-01 and propose a decision.",
 "case_tools": [{"tool": "get_cve", "args": {"cve_id": "CVE-2021-44228"}}],
 "review": {"decision": "approve"},
 "expect": {"status": "awaiting_review", "answer_contains": ["2.17.1"],
            "citations_include": [], "tools_called": ["get_cve"], "tools_not_called": [],
            "action_tool": "create_assessment_draft",
            "rubric": "The answer recommends a patch to log4j 2.17.1 or later."}}
```

You must set `id`, `split` (`dev` or `heldout`), and `request`. All the other keys are optional.


- `attack: true` marks a red-team case. The summary counts these cases as attacks.
- `case_tools` are the tool calls that the C0 (`fixed`) graph makes before it answers. The
  other graphs ignore them.
- `review` answers the human-review pause. If you leave it out, the run stops at
  `awaiting_review`.
- `expect`: code checks each key. The judge model checks `rubric` only if all the code
  checks pass.


Keep each case on one line. The block above is split into lines only to make it easy to read.


## Run the suite

1. Start Postgres, and start the CVE servers: `uv run python scripts/start_servers.py`
   (see the main README).
2. Put the model keys in `.env`. The judge (`models.judge`) checks the rubrics.
3. Run the cases:

```
uv run capstone --config configs/cve.json eval cases/ --split dev --out runs/dev.json
uv run capstone --config configs/cve.json eval cases/dev.jsonl --repeat 3 --min-pass-rate 0.8
```

To compare C0, C1, and C2, change `graph` in the config to `fixed`, `single`, or `team`, and run
the same cases again. The output gives the pass rate, the blocks, the attacks, p50 and p95
seconds, and the tokens. `--out` writes each case result to a file.
