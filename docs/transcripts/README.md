# Transcripts

Each file is the full transcript of one thread, in the standard format of `capstone transcript`.
`scripts/start.py` writes this format. A file has every message of the graph and of each agent,
the tool calls and results, the review requests and answers, and the end state.


| File | Config | Request | End state |
|---|---|---|---|
| `free-c1-log4shell-01-43816992.txt` | `free` (C1, `nvidia/nemotron-3-ultra-550b-a55b:free`) | What is CVE-2021-44228 and how severe is it? | done |
| `free-c1-log4shell-02-bffb7a34.txt` | `free` | What is CVE-2021-44228 and how severe is it? | done |
| `free-c1-log4shell-03-96fdad20.txt` | `free` | How severe is CVE-2021-44228? | done |
| `free-c1-log4shell-04-237314aa.txt` | `free` | What is CVE-2021-44228 and how severe is it? | done |


To add a transcript, run:

```
.\.venv\Scripts\python.exe scripts\start.py --config free --out docs\transcripts\<name>.txt "your request"
```