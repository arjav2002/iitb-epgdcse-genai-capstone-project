# Scope and requirement coverage

Sources: the latest team archive, including the revised proposal and HLD,
and the instructor's `capstone_fullstack_projects.pdf`, pages 1-6 and 17.
Original documents are not copied into this repository.


The current user instructions take priority: use case undecided, data later,
very little synthetic demo content, and no dashboard yet.
The CTO pilot and React UI in the team documents are not current commitments.


Native uv setup is the current run path. Container deployment from the instructor
guide is deferred at the user's request.


| Area | This scaffold | Work needed for final assessment |
| --- | --- | --- |
| Retrieval | File parsing, metadata, BM25/vector RRF, decomposition, replaceable reranker | Real corpus, logical domain chunking, cross-encoder, 30+ labels and measured Recall@5 |
| MCP | Four FastMCP servers, typed schemas, structured domain errors, read/write metadata | Domain tools, operational server retries and reviewed access policy |
| Graph | TOML nodes/edges, typed state, bounded revision, Postgres checkpoints | Domain routing, richer replan and a rehearsed recovery demo |
| Memory | Optional LangGraph store, approved records and reviewed lessons, conditions, expiry, deletion | Summarization strategy, correction workflow and on/off experiment |
| Planning and agents | Visible plan, three generic specialists, tool observations and bounded ReAct | Domain roles, live model evaluation and a fair single-agent baseline |
| Governance | Code rules, evidence gaps, exact hash approval, edits, independent write validation | Reviewed domain rule pack and validated specialist veto contracts |
| Security | File roots, named read queries, token auth, scoped reads, scrubbing and no-write simulation | Full identity model, classifier layers, 30+ attack labels and false-block measurements |
| Improvement | Pending lessons require human review and matching conditions | Automatic development-only reflection, frozen playbook and held-out comparison |
| Evaluation | External JSONL runner, structural checker, threshold exit, no label leakage | 60+ reviewed cases, separate scenario families, judge calibration on 20+ labels |
| Experiments | Graph and feature settings support isolated variations | Fair C0/C1/C2 and E1-E4 protocols, three final repeats, cost and error analysis |
| Operations | Native uv setup, migrations, CI, audit/SSE events, metrics endpoint | Container deployment, tracing integration, Grafana, alert, clean install and deliberate failed eval gate |
| Submission | README, diagram, memory and threat policies | Evaluation report, contribution log, slides and backup recording |
| UI and exports | API documentation and Markdown record export | UI and PDF export deferred at the user's request |


The instructor guide defines the final bar, not a claim that this scaffold meets it.
No gold dataset, attack corpus, human labels, measured quality, or final report is invented.
Choose the use case and reviewed data before completing those parts.
