import operator
from decimal import Decimal, InvalidOperation

from capstone.core.config import Rule
from capstone.core.security import DomainError
from capstone.modules.deliberation.models.decision import DecisionPayload, Option, RuleResult
from capstone.modules.knowledge.models.passage import Passage


class PolicyEngine:
    def __init__(self, rules: list[Rule]):
        self.rules = rules

    def check(self, options: list[Option]) -> list[RuleResult]:
        results = []
        comparisons = {
            "eq": operator.eq,
            "ne": operator.ne,
            "lt": operator.lt,
            "lte": operator.le,
            "gt": operator.gt,
            "gte": operator.ge,
            "in": lambda actual, expected: actual in expected,
        }
        for option in options:
            for rule in self.rules:
                actual = option.model_dump()
                missing = False
                for component in rule.path.split("."):
                    if not isinstance(actual, dict) or component not in actual:
                        missing = True
                        break
                    actual = actual[component]
                status = "MISSING"
                if not missing:
                    try:
                        passed = comparisons[rule.op](actual, rule.expected)
                    except TypeError as error:
                        raise DomainError(
                            "INVALID_INPUT", f"Rule {rule.id} received incompatible facts."
                        ) from error
                    status = "PASS" if passed else "BLOCK"
                results.append(
                    RuleResult(
                        rule_id=rule.id,
                        option_id=option.id,
                        status=status,
                        message=f"{rule.path}: {status.lower()}",
                    )
                )
        return results

    def validate(
        self,
        payload: DecisionPayload,
        passages: list[Passage],
        assurance_results: list[RuleResult] | None = None,
    ) -> DecisionPayload:
        payload = payload.model_copy(deep=True)
        ids = {option.id for option in payload.options}
        if len(payload.ranking) != len(ids) or set(payload.ranking) != ids:
            raise DomainError("INVALID_RANKING", "Rank every option exactly once.")
        allowed = {passage.id: passage for passage in passages}
        claims = payload.rationale + payload.objections
        for claim in claims:
            for citation in claim.citations:
                passage = allowed.get(citation.passage_id)
                if (
                    passage is None
                    or passage.tenant_id != payload.tenant_id
                    or citation.quote not in passage.text
                ):
                    raise DomainError("INVALID_CITATION", "A citation is not in allowed evidence.")
        payload.rule_results = (
            self.check(payload.options) if assurance_results is None else assurance_results
        )
        selected = [
            result for result in payload.rule_results if result.option_id == payload.ranking[0]
        ]
        if any(result.status == "BLOCK" for result in selected):
            payload.status = "BLOCKED"
        elif (
            not selected
            or not payload.rationale
            or not passages
            or any(claim.evidence_gap for claim in payload.rationale)
            or any(result.status == "MISSING" for result in selected)
        ):
            payload.status = "NEEDS_EVIDENCE"
        else:
            payload.status = "READY"
        return payload


def calculate_cost(amount: str, quantity: str, currency: str, period: str) -> dict:
    try:
        unit, count = Decimal(amount), Decimal(quantity)
    except InvalidOperation as error:
        raise DomainError("INVALID_INPUT", "Use finite decimal numbers.") from error
    if (
        not unit.is_finite()
        or not count.is_finite()
        or unit < 0
        or count < 0
        or not currency.strip()
        or not period.strip()
    ):
        raise DomainError("INVALID_INPUT", "Cost needs nonnegative values, currency, and period.")
    return {"amount": str(unit * count), "currency": currency, "period": period}
