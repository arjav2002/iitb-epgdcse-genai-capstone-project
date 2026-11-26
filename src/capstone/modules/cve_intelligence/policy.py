"""The CVE governance gate: Mrunal's rules, checked by the engine's `policy` node.

The rules are rows in `app.governance_rule`, and his `check_policy` tool tests them in code.
The agents can call `check_policy` too, but they can skip it. This rule runs in the `policy` node,
so the model cannot skip it. It checks the action that would be written, not the answer text:

- The decision must be one of `DECISIONS`, the values that the rules match on.
- `BLOCK` blocks the run. `NEEDS_EVIDENCE` blocks the run if the answer cites no evidence.
- `NEEDS_APPROVAL` and other matched effects are notes for the reviewer. Every action goes to
  human review already.
- If the check cannot run, the run is blocked (fail closed).

The rules are in `MCP/governance_rules.json`; `MCP/seed_governance_rules.py` loads them.
Config: `"policies": ["capstone.modules.cve_intelligence.policy:governance"]`."""

from langchain_core.tools import BaseTool

from capstone.policies import Verdict, payload

GATED = {"create_assessment_draft"}
"""The action tools that write a remediation decision for a finding."""

DECISIONS = ("patch", "mitigate", "defer", "accept_risk")
"""The same values as `Decision` in `MCP/cve_mcp.py`."""


async def governance(state: dict, tools: dict[str, BaseTool]) -> Verdict:
    action = (state.get("result") or {}).get("action")
    if not action or action.get("tool") not in GATED:
        return Verdict()
    check, sql = tools.get("check_policy"), tools.get("run_readonly_sql")
    if check is None or sql is None:
        return Verdict(["governance_check_unavailable"])
    arguments = action.get("arguments") or {}
    try:
        finding_id, option = int(arguments["finding_id"]), str(arguments["decision"])
    except (KeyError, TypeError, ValueError):
        return Verdict(["governance_check_needs_finding_id_and_decision"])
    if option not in DECISIONS:
        return Verdict([f"governance_unknown_decision:{option}"])
    try:
        found = payload(
            await sql.ainvoke(
                {"sql": f"SELECT cve_id FROM app.exposure_finding WHERE finding_id = {finding_id}"}
            )
        )
        rows = found["data"]["rows"] if found.get("ok") else []
        if not rows:
            return Verdict([f"governance_finding_not_found:{finding_id}"])
        cve_id = rows[0]["cve_id"]
        result = payload(await check.ainvoke({"cve_id": cve_id, "option": option}))
        if not result.get("ok"):
            return Verdict(["governance_check_failed"])
        data = result["data"]
    except Exception:  # noqa: BLE001 - fail closed: no check means no write
        return Verdict(["governance_check_failed"])
    verdict = Verdict()
    cited = bool(state["result"].get("citations"))
    if not data.get("rules_count"):
        verdict.notes.append("governance: no active rules")
    for rule in data.get("rules") or []:
        if not rule.get("matched"):
            continue
        name = f"governance:{rule.get('name') or rule.get('rule_id')}:{rule.get('outcome')}"
        outcome = rule.get("outcome")
        blocks = outcome == "BLOCK" or (outcome == "NEEDS_EVIDENCE" and not cited)
        (verdict.violations if blocks else verdict.notes).append(name)
    return verdict
