from capstone.modules.deliberation.models.decision import AgentResult


def complete_ranking(result: AgentResult, request: dict) -> str | None:
    expected = {option["id"] for option in request["options"]}
    if set(result.ranking) != expected or len(result.ranking) != len(expected):
        return "Rank every supplied option ID exactly once."
    return None


def objection_or_abstention(result: AgentResult, request: dict) -> str | None:
    if not result.objections and not result.no_substantiated_flaw:
        return (
            "Give a supported objection, or explicitly set no_substantiated_flaw=true. "
            "Do not invent a flaw."
        )
    return None


OUTPUT_VALIDATORS = {
    "complete_ranking": complete_ranking,
    "objection_or_abstention": objection_or_abstention,
}
