from operator import ge, le

from capstone.modules.cve_intelligence.intake import AssuranceCheck, Constraints, Rollout


def check_rollout(rules: Constraints, plan: Rollout) -> list[AssuranceCheck]:
    checks = [
        ("availability", plan.minimum_healthy_replicas, rules.minimum_healthy_replicas, ge),
        ("containment_deadline", plan.containment_minutes, rules.containment_deadline_minutes, le),
        ("patch_deadline", plan.patch_complete_minutes, rules.patch_deadline_minutes, le),
    ]
    results = []
    for name, actual, required, compare in checks:
        if actual is None or required is None:
            result = AssuranceCheck(
                id=name,
                status="missing_information",
                reason="Supply both the plan value and case constraint.",
            )
        elif compare(actual, required):
            result = AssuranceCheck(
                id=name,
                status="pass",
                reason=f"Plan value {actual} meets case constraint {required}.",
            )
        else:
            result = AssuranceCheck(
                id=name,
                status="fail",
                reason=f"Plan value {actual} violates case constraint {required}.",
            )
        results.append(result)

    if rules.rollback_required is None:
        rollback = AssuranceCheck(
            id="rollback",
            status="missing_information",
            reason="Specify whether rollback is required.",
        )
    elif rules.rollback_required and not (plan.rollback_plan or "").strip():
        rollback = AssuranceCheck(
            id="rollback", status="missing_information", reason="The case requires a rollback plan."
        )
    else:
        rollback = AssuranceCheck(
            id="rollback", status="pass", reason="The plan meets the rollback requirement."
        )
    results.append(rollback)
    return results


def decision_rules(checks: list[dict]):
    from capstone.modules.deliberation.models.decision import RuleResult

    status = {"pass": "PASS", "fail": "BLOCK", "missing_information": "MISSING"}
    return [
        RuleResult(
            rule_id=check["id"],
            option_id=check["option_id"],
            status=status[check["status"]],
            message=check["reason"],
        )
        for check in checks
    ]
