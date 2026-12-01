# Capstone evaluation report

**Branch** `fix/prompt-config` · **Run date** 28 November 2026

Docker ran the CVE, inventory, RAG, and Tavily web-search MCPs. The evidence came from the `cve_datastore` dump restored into PostgreSQL with pgvector. The benchmark contains **20 dev questions** and **40 held-out questions**.

| Config | Workflow | Test result |
| --- | --- | --- |
| **C0** | Fixed evidence and one answer-generation call. | Smoke pilots and 15 fresh development runs for judge calibration. |
| **C1** | One agent chooses and calls read tools, then answers with citations. | The `DET-001` pilot completed using 9,976 provider tokens. |
| **C2** | Planner, supervisor, specialists, and critic with policy, safety, and approval gates. | With Llama Guard 4, **12/20** passed provisionally on the first dev run. Initial retries recovered **5 of 8 failures**. |

| Role | Model or service |
| --- | --- |
| Main LLM in live evals | OpenRouter `qwen/qwen3.7-plus` |
| Embeddings | OpenRouter `openai/text-embedding-3-small`. Re-indexed 3,857 RAG chunks at 1,536 dimensions. |
| Reranker | Local CPU `cross-encoder/ms-marco-MiniLM-L6-v2`. Hit@5 improved from 8/21 to 14/21 on the retrieval dev set. |
| Safety guard | **`openai/gpt-oss-safeguard-20b`** is enabled in the CVE profile and checks the question and final answer. Llama Guard 4 was used for the baseline. |
| Rubric judge | Codex `gpt-6.2-sol`, chosen for detailed rubric judgment. It graded saved outputs using **zero OpenRouter tokens or credits**. |

## Follow-up results

- **Guard comparison.** Safeguard allowed two saved defensive answers that Llama Guard blocked. Both blocked the credential-theft control. Safeguard also delivered a correct answer in the fresh C2 Snapshot comparison. Llama Guard blocked its correct answer. Log4Shell’s saved answer still failed its content rubric.
- **Live Safeguard verification.** `SNAPSHOT-EXPOSURE-03` passed both rubric requirements via the authenticated LangGraph API and cited the inventory finding. Every expected stage ran, including **two Safeguard calls** (input and output). The run took **52s**, using **23,089 tokens** for **$0.0065**.
- **Ghostcat.** The **160k shared cap** stopped the run. At **240k shared**, the **36k** and **55k** supervisor trials stopped at their supervisor limits after **205,484** and **176,380** provider tokens respectively. A passing configuration remains unverified.

**Limits and spend.** The shared C2 cap rose from **34k–36k** in pilots to **65k** for the full dev run and **100k–240k** for retries. Hard-case output rose from **1,800 to 4,096** tokens per call and the timeout from **180s to 540s**. The dollar cap applied throughout. OpenRouter charges were **$0.21** for C2 dev, **$0.36** for initial retries, and **$0.20** for follow-ups.

**Verification.** **164 pytest tests** passed in the eval workspace. The isolated Safeguard integration passed **149 tests** and Ruff lint and formatting checks.

**Judge agreement.** Cohen’s κ was **1.00** against 21 AI-assisted reference labels. Codex and the reference agreed on all 18 passes and 3 failures. This is preliminary AI-to-AI agreement. Independent human calibration and the held-out comparison are pending.

[Dev run](../artifacts/runtime/c2-dev-report.json) · [Initial retries](../artifacts/runtime/c2-retest-report.json) · [Guard comparison](../artifacts/runtime/c2-guard-comparison-replay.json) · [Live rubric run](../artifacts/runtime/c2-safeguard-live-rubric.json) · [Ghostcat trace](../artifacts/c2-retry-ghostcat-240k-supervisor-55k.log) · [Judge agreement](../artifacts/runtime/calibration-ai-agreement.json)
