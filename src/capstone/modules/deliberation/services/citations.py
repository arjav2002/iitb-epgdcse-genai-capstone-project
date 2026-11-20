from pydantic import JsonValue

from capstone.core.security import DomainError
from capstone.modules.deliberation.models.decision import AgentTurn

EVIDENCE_INSTRUCTIONS = """
CITING EVIDENCE
- Use only the short IDs (E1, E2, ...) from the current evidence list as passage_id.
- Copy a short, exact substring of that passage into quote. Cite the passage that supports
  the claim, and keep rollout comparisons in the ranking and supported rationale.
- Each claim or objection needs at least one citation or explicit evidence_gap=true.
  Omit unnecessary claims. If evidence is missing, describe the gap without asserting a fact.
- Earlier reviews and tool observations are context. Cite only the current evidence list.
- If validation feedback is present, correct the indicated output and return a final result.
"""


class EvidenceReferences:
    def __init__(self, evidence: list[dict]) -> None:
        self.passages = {passage["id"]: passage for passage in evidence}
        self.aliases = {
            passage_id: f"E{index}" for index, passage_id in enumerate(self.passages, 1)
        }
        self.ids = {alias: passage_id for passage_id, alias in self.aliases.items()}

    def prompt_context(self, value: JsonValue) -> JsonValue:
        if isinstance(value, list):
            return [self.prompt_context(item) for item in value]
        if isinstance(value, dict):
            return {
                key: self.aliases.get(item, item)
                if key in {"id", "passage_id"} and isinstance(item, str)
                else self.prompt_context(item)
                for key, item in value.items()
            }
        return value

    def response_schema(self) -> dict:
        schema = AgentTurn.model_json_schema()
        schema["anyOf"] = [
            {
                "required": [result],
                "properties": {result: {"type": "object"}, other: {"type": "null"}},
            }
            for result, other in (("final", "tool_call"), ("tool_call", "final"))
        ]
        definitions = schema["$defs"]
        definitions["Claim"]["anyOf"] = [
            {"required": ["citations"], "properties": {"citations": {"minItems": 1}}},
            {"required": ["evidence_gap"], "properties": {"evidence_gap": {"const": True}}},
        ]
        if self.ids:
            definitions["Citation"]["properties"]["passage_id"]["enum"] = list(self.ids)
        return schema

    def resolve(self, turn: AgentTurn) -> AgentTurn:
        if turn.final is not None:
            for claim in turn.final.claims + turn.final.objections:
                for citation in claim.citations:
                    passage_id = self.ids.get(citation.passage_id)
                    if (
                        passage_id is None
                        or citation.quote not in self.passages[passage_id]["text"]
                    ):
                        raise DomainError(
                            "INVALID_CITATION", "Use a visible evidence ID and its exact quote."
                        )
                    citation.passage_id = passage_id

        if turn.tool_call is not None and turn.tool_call.name == "evidence.get_passage":
            arguments = turn.tool_call.arguments
            alias = arguments.get("passage_id")
            if isinstance(alias, str) and alias in self.ids:
                arguments["passage_id"] = self.ids[alias]
        return turn
