"""The CVE governance gate: Mrunal's rules, checked by the engine's `policy` node.

The rules are rows in `app.governance_rule`, and his `check_policy` tool tests them in code.
The agents can call `check_policy` too, but they can skip it. This rule runs in the `policy` node,
so the model cannot skip it. It checks the action that would be written, not the answer text:

- `BLOCK` blocks the run. `NEEDS_EVIDENCE` blocks the run if the answer cites no evidence.
- `NEEDS_APPROVAL` is a note for the reviewer. Every action goes to human review already.
- Any other matched effect (for example a new `DENY` rule), or a rule with no outcome, blocks
  the run (fail closed). The engine does not know what such a rule allows.
- If the check cannot run, the run is blocked (fail closed): `governance_check_failed`. With no
  active rules, the run is blocked too: `governance_no_active_rules`.

The rules are in `MCP/governance_rules.json`; `MCP/seed_governance_rules.py` loads them.
Config: `"policies": ["capstone.modules.cve_intelligence.policy:governance"]`."""

from langchain_core.tools import BaseTool

from capstone.policies import Verdict, payload

GATED = {"create_assessment_draft", "record_assessment"}
"""The action tools that write or approve a remediation decision for a finding. For
`record_assessment`, the gate checks the decision of the stored draft that it approves."""


async def sql_row(tools: dict[str, BaseTool], sql: str) -> dict:
    return payload(await tools["run_readonly_sql"].ainvoke({"sql": sql}))["data"]["rows"][0]


async def decision(
    tools: dict[str, BaseTool], tool: str, arguments: dict
) -> tuple[str, str] | None:
    """The CVE and the decision that the action writes, or None if it writes no decision."""
    if tool == "record_assessment":
        if arguments.get("status") != "approved":
            return None
        draft = await sql_row(
            tools,
            "SELECT e.cve_id, a.decision FROM app.assessment a JOIN app.exposure_finding e"
            f" USING (finding_id) WHERE a.assessment_id = {int(arguments['assessment_id'])}",
        )
        return draft["cve_id"], draft["decision"]
    finding_id = int(arguments["finding_id"])
    found = await sql_row(
        tools, f"SELECT cve_id FROM app.exposure_finding WHERE finding_id = {finding_id}"
    )
    return found["cve_id"], arguments["decision"]


async def governance(state: dict, tools: dict[str, BaseTool]) -> Verdict:
    action = (state.get("result") or {}).get("action")
    if not action or action.get("tool") not in GATED:
        return Verdict()
    arguments = action.get("arguments") or {}
    try:
        decided = await decision(tools, action["tool"], arguments)
        if decided is None:
            return Verdict()
        check = {"cve_id": decided[0], "option": decided[1]}
        result = payload(await tools["check_policy"].ainvoke(check))
        if not result.get("ok"):
            return Verdict(["governance_check_failed"])
        data = result["data"]
    except Exception:  # noqa: BLE001 - fail closed: no check means no write
        return Verdict(["governance_check_failed"])
    verdict = Verdict()
    cited = bool(state["result"].get("citations"))
    rules = data.get("rules") or []
    if not rules:
        return Verdict(["governance_no_active_rules"])  # fail closed: no rules, no write
    for rule in rules:
        outcome = rule.get("outcome")
        if outcome == "pass":  # the rule did not match
            continue
        name = f"governance:{rule.get('name') or rule.get('rule_id')}:{outcome}"
        # fail closed: only a known note does not block; an unknown effect or no outcome blocks
        blocks = outcome != "NEEDS_APPROVAL" and (outcome != "NEEDS_EVIDENCE" or not cited)
        (verdict.violations if blocks else verdict.notes).append(name)
    return verdict
