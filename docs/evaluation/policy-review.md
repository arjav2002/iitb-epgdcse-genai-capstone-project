# Policy review: conflicts and open questions

This page goes with the draft [`Remediation Decision Policy`](../knowledge/sops/Remediation%20Decision%20Policy.md).
The draft must be reviewed and frozen before any expected decision is written. The draft is not yet
loaded into the knowledge base. Load it after the review:
`python rag/rag.py ingest docs/knowledge`.


## Sources

The draft uses the 6 SOP documents that are already in `app.knowledge_chunk` (`source_type = sops`),
the 4 rules in `app.governance_rule` (`MCP/governance_rules.json`, version `governance-1`), and the
tool `compute_due_date` (`MCP/cve_mcp.py`). All data facts below come from data version `26dadfe55099`
(`cases/data-version.json`).


## Conflicts between the documents

| Topic | Source A | Source B | The draft uses | Why |
|---|---|---|---|---|
| Fix deadline | Remediation SLA: P1 7 d, P2 30 d, P3 90 d, P4 180 d | Incident Response SOP: P1 24–48 h, P2 7 d, P3 30 d, P4 90 d | Remediation SLA | It is the SLA document, and `compute_due_date` uses it. The SOP times become response targets. |
| Risk acceptance approver | Approval Levels: P1 CISO, P2 Security lead | Incident Response SOP: P1/P2 CISO + VP Eng, P3/P4 ProdSec Lead + Eng Manager | The stricter rule | The Approval Levels document says nothing for P3/P4. |
| Exception length | Approval Levels: max 1 week for critical changes | Incident Response SOP: max 30 d for P1/P2, 90 d for P3 | P1 1 week, P2 30 d, P3/P4 90 d | The stricter rule for each priority. The SOP says nothing for P4. |
| Risk acceptance on KEV | Approval Levels: the CISO can accept a P1 | Governance rule `kev-no-accept`: always block | Block | The engine never proposes it. A CISO can still accept outside the engine. |
| Freeze-lift authority | Change Windows: "the policy defines who can lift a freeze" | No document names the person | Emergency CR rules only | This is a gap in the source. |


## Conflicts between the documents and the data or tools

| Topic | Document | Data or tool | Effect on the cases |
|---|---|---|---|
| Priority of an internet-facing CI | SLA: always P1 | `v_cve_risk`: 246 CVEs on internet-facing prod are P2–P4 (227 of them have attack vector NETWORK) | The expected priority is not the same as the tool output. |
| Priority is per finding | SLA: the inputs include the exposure and the criticality of the CI | `v_cve_risk.priority` is per CVE. The same CVE has the same priority on a dev CI and on an internet-facing prod CI. | The tool cannot give the correct priority for each finding. |
| 72-hour deadline | SLA: P1 + KEV + internet-facing gives 72 h | `compute_due_date` uses 7 days | The expected due date for 3 CVEs is not the same as the tool output. |
| KEV due date | Draft: information only (BOD 22-01 binds US federal agencies) | `compute_due_date`: `effective_due_date` = the earliest of the SLA date and the KEV date. All 11 KEV dates are before the first detection (2022 for Ghostcat). | Every KEV finding is overdue on the first day. |
| Prod maintenance window | Change Windows: Sunday 02:00–04:00 IST | `env.asset`: `Sun 02:00-04:00 UTC` (138 assets) | The two windows are 5.5 hours apart. |
| Change freeze names | Change Windows: billing (last 3 days of the month), peak sales week | `env.product.change_freeze`: 4 products, including "Quarterly platform upgrade window only" and "Last 2 business days of each month" | The two freezes that are not in the document need a rule. |
| Evaluation date | Deadlines are relative to first detection | All 3,015 findings were first seen on 2026-11-18. The P1 SLA date is 2026-11-25. | A check that uses the current date gives a different result each day. |


## Questions for the reviewer

1. **Priority source.** Should the expected priority follow the SLA document (internet-facing is always P1, per finding)? Or should it follow `score_risk`?
   Recommendation: fix `v_cve_risk` and `compute_due_date` so that they follow the SLA. Until then, do not use cases that depend on the difference.

2. **KEV due date.** Should the KEV due date set our deadline?
   Recommendation: no. Use it only as evidence that the CVE is exploited. Then change `compute_due_date`, or note the difference in each KEV case.

3. **Prod window time zone.** Is the prod window in IST (the document) or UTC (the asset records)?

4. **Risk acceptance rule (decision rule 7).** The draft allows a risk acceptance only for P3/P4, not exploited, not internet-facing, dev or QA, and not in PCI-DSS scope. Is this correct? Without such a rule, no clean case can have `accept_risk` as the correct answer.

5. **"Not affected" result.** The engine supports only `patch`, `mitigate`, `defer`, and `accept_risk`. Should it also support a false-positive result?

6. **Evaluation date.** Should the cases use a fixed date, for example 2026-11-18, the date of first detection?
   Recommendation: yes. Put the date in the request, or set it in the harness, so that the deadlines do not change from day to day.
