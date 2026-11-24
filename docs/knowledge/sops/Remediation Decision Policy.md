# Remediation Decision Policy
Document type: Policy / Decision rules
Owner: Security team
Status: DRAFT. The Security team must review this document before it is used.
Document date: 2026-11-24
Subject: How to choose the remediation decision for one finding (one CVE on one Configuration Item, CI), the deadline, and the approver.

This document uses the rules of these documents: Vulnerability Remediation SLA, Change and Risk Approval Levels, Change and Maintenance Windows, Upgrade and Patch Process, and the CVE and Vulnerability Incident Response SOP. Where these documents do not agree, this document states the rule that applies.

---

## Decisions

Each finding gets exactly one decision.

- patch: Apply the vendor fix, or upgrade the CI to a fixed and supported version, before the deadline.
- mitigate: Put compensating controls in place before the deadline, because no fix exists or because the fix cannot be applied in time. A mitigation always includes a plan for the permanent fix.
- defer: Plan the fix for a date after the deadline. A deferral needs an approved exception with a target date, the compensating controls that are in place, and the approver.
- accept_risk: Do not plan a fix. A risk acceptance needs the approver, the reason, and an expiry date. The risk is reviewed again on the expiry date.

If the evidence shows that the CI is not affected (for example, the installed version is outside the affected range), do not make a decision. Report the finding as a false positive, with the evidence.

---

## Facts to collect before a decision

Collect and cite these facts for the finding:

- Exploitation: Is the CVE in the CISA KEV catalog? What is the SSVC exploitation status (none, poc, active)?
- Priority and risk score of the finding.
- Fix: Is a fixed version available? Which version?
- Installed product and version on the CI. Is the product end of life (EOL)?
- The CI: environment, internet exposure, business criticality, compensating controls, and compliance scope.
- The product of the CI: change freeze, maximum change downtime, and minimum healthy replicas.
- The maintenance window of the CI, and the date of first detection.

If a fact is missing, say that it is missing. Do not guess it. A decision without a priority or without the fix status is not complete.

---

## Decision rules

Apply the rules in this order. Use the first rule that matches.

1. Exploited, fix available. The CVE is in the CISA KEV catalog, or its SSVC exploitation status is active, and a fix exists. Decision: patch. Do not defer and do not accept the risk. If the fix cannot be applied before the deadline (for example, because of a change freeze), also put compensating controls in place now, and apply the fix as an emergency change.

2. Exploited, no fix. Decision: mitigate, before the P1 deadline. Apply the fix when the vendor releases it.

3. End-of-life product. Decision: patch (upgrade to a supported version) if the upgrade can be done before the deadline. If it cannot, mitigate (isolate the CI) and plan the upgrade. Do not accept the risk for EOL software.

4. Not exploited, no fix. Decision: mitigate, before the deadline of the priority. Apply the fix when the vendor releases it.

5. Not exploited, fix available, P1 or P2. Decision: patch before the deadline. Defer only when the fix cannot be applied before the deadline, because a change freeze covers all windows before the deadline, or because the 7-day staging soak cannot finish before the deadline. A deferral needs compensating controls and an approved exception.

6. Not exploited, fix available, P3 or P4. Decision: patch in a normal maintenance window before the deadline. Defer when a change freeze covers the windows before the deadline, or when the fix needs a major-version upgrade. A deferral needs compensating controls and an approved exception.

7. Risk acceptance. Accept the risk only when all of these are true: the priority is P3 or P4, the CVE is not exploited, the CI is not internet-facing, and the CI is in the dev or QA environment. The CI must not be in the PCI-DSS scope. In all other cases, do not accept the risk.

---

## Priority

Priority comes from the risk score and the P1–P4 rules of the Vulnerability Remediation SLA. The inputs are KEV, EPSS, CVSS, internet exposure, and the criticality of the CI.

These findings are always P1, whatever the risk score:
- a vulnerability with direct impact on an internet-facing CI,
- a vulnerability that impacts the functioning of the product,
- a globally exploited vulnerability, for example CVE-2026-109618 and CVE-2026-109619.

---

## Deadlines

- P1: 7 calendar days. P1 on the CISA KEV catalog and on an internet-facing CI: 72 hours.
- P2: 30 calendar days.
- P3: 90 calendar days.
- P4: 180 calendar days.

The clock starts at first detection when a fix exists. When no fix exists, the clock for the fix starts when the vendor releases it. The compensating controls have the deadline of the priority.

The CISA KEV due date applies to US federal agencies (BOD 22-01). It does not set our deadline. Use the KEV date added as evidence that the CVE is exploited.

The deadlines of the CVE and Vulnerability Incident Response SOP (for example, 24–48 hours for a P1 fix) are targets for the response team. The deadlines in this section are the deadlines for the decision.

---

## Change windows and change freezes

- Apply each change in the maintenance window of the CI.
- During a change freeze of the product, do not make normal changes.
- An emergency change outside the window, or during a freeze, is allowed only for a CISA KEV vulnerability or for a P1 on an internet-facing CI. It needs an Emergency CR, approved by the HOD, the Change Manager, and the stakeholder leaders on call.
- For a clustered CI, upgrade one node at a time and keep the minimum healthy replicas online. For a single-instance CI, the change must fit the maximum change downtime of the product.

---

## Approvals

- A person approves each decision. The engine never approves its own decision.
- No self-approval. An approval applies only to the exact change record. An approval expires when the change schedule expires.
- Changes: standard changes are pre-approved. A normal change on staging or non-critical production needs the owning team lead. A normal change on production with criticality 3–5 needs the team lead and the CAB.
- Exceptions (defer): P1 and P2 need written sign-off from the CISO and the VP of Engineering. P3 and P4 need the Product Security Lead and the Engineering Manager. The Change Manager or the HOD approves the new schedule.
- Maximum exception length: P1, 1 week. P2, 30 days. P3 and P4, 90 days. A P1 exception longer than 1 week goes to the president for escalation.
- Risk acceptance: P1 and P2 need the CISO and the VP of Engineering. P3 and P4 need the Product Security Lead and the Engineering Manager.

---

## Governance rules that block a decision

These rules are checked in code. A decision that breaks a rule cannot continue.

- No risk acceptance for a CVE in the CISA KEV catalog (block).
- No deferral or risk acceptance while the CVE is actively exploited (block).
- A deferral or risk acceptance on a PCI-DSS or SOC2 CI must cite evidence (needs evidence).
- A risk acceptance on an internet-facing production CI needs explicit approval (needs approval).

---

## Evidence

- Cite the evidence for each fact in the decision.
- A deferral or a risk acceptance must cite the compensating controls and the reason.
- When two sources do not agree, show both, and say which one the decision uses and why.
