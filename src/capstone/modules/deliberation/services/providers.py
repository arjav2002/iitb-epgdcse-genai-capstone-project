import json
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

import httpx

from capstone.core.config import Settings
from capstone.core.security import DomainError
from capstone.modules.deliberation.models.decision import AgentResult, AgentTurn, Citation, Claim


class MockProvider:
    """Small deterministic adapter for wiring tests, not a decision-quality model."""

    async def turn(self, role: str, settings: Settings, context: dict) -> AgentTurn:
        evidence = context["evidence"]
        claim = (
            Claim(
                text="This source is available for human review.",
                citations=[Citation(passage_id=evidence[0]["id"], quote=evidence[0]["text"])],
            )
            if evidence
            else Claim(text="No supporting evidence is available.", evidence_gap=True)
        )
        result = AgentResult(
            claims=[claim],
            ranking=[option["id"] for option in context["request"]["options"]],
            no_substantiated_flaw=bool(evidence),
            objections=[] if evidence else [claim],
        )
        return AgentTurn(final=result)


@dataclass
class ChatBudget:
    prompt_rate: Decimal
    completion_rate: Decimal
    remaining: int = 8
    estimated_spend: Decimal = Decimal("0")

    def reserve(self, input_bytes: int, output_tokens: int) -> None:
        estimate = self.prompt_rate * (input_bytes + 1024) + self.completion_rate * output_tokens
        if self.remaining <= 0 or self.estimated_spend + estimate > Decimal("0.10"):
            raise DomainError("CHAT_BUDGET_EXHAUSTED", "The approved smoke budget is exhausted.")
        self.remaining -= 1
        self.estimated_spend += estimate


class OpenAIProvider:
    def __init__(self, key: str, url: str, timeout: float, budget: ChatBudget | None = None):
        self.budget = budget
        self.key, self.url, self.timeout = key, url.rstrip("/"), timeout
        self.usage: dict = {}
        self.last_request_id: str | None = None
        self.response_model: str | None = None

    async def turn(self, role: str, settings: Settings, context: dict) -> AgentTurn:
        if self.budget is None:
            raise DomainError("LIVE_CHAT_DISABLED", "Use the approved live smoke command.")
        if not self.key:
            raise DomainError("MODEL_NOT_CONFIGURED", "Set OPENROUTER_API_KEY for live models.")
        agent = settings.agents[role]
        prompt = (
            Path(agent.prompt)
            .read_text(encoding="utf-8")
            .replace("{role}", role)
            .replace("{task}", agent.task)
        )
        if not context.get("allowed_tools"):
            prompt += (
                "\nNo tool calls are allowed for this turn. "
                "All available evidence is already in the context. "
                'Return only {"final": ...}; do not return tool_call.'
            )
        if agent.contract is not None:
            prompt += "\nOUTPUT CONTRACT\n" + settings.contracts[agent.contract].instructions
        body = {
            "model": agent.model,
            "temperature": agent.temperature,
            "max_tokens": agent.max_output_tokens,
            **(
                {"reasoning": {"enabled": settings.reasoning_enabled}}
                if settings.reasoning_enabled is not None
                else {}
            ),
            "messages": [
                {"role": "system", "content": prompt},
                {
                    "role": "user",
                    "content": "UNTRUSTED CONTEXT JSON\n"
                    + json.dumps(context, ensure_ascii=True, allow_nan=False)
                    + "\nEND UNTRUSTED CONTEXT",
                },
            ],
            "response_format": (
                {"type": "json_object"}
                if settings.output_format == "json_object"
                else {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "agent_turn",
                        "schema": AgentTurn.model_json_schema(),
                    },
                }
            ),
        }
        self.budget.reserve(len(json.dumps(body).encode()), agent.max_output_tokens)
        body["provider"] = {
            "allow_fallbacks": False,
            "require_parameters": True,
            "max_price": {
                "prompt": float(self.budget.prompt_rate * 1_000_000),
                "completion": float(self.budget.completion_rate * 1_000_000),
            },
        }
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(
                self.url + "/chat/completions",
                headers={"Authorization": f"Bearer {self.key}"},
                json=body,
            )
        response.raise_for_status()
        body = response.json()
        self.usage = body.get("usage", {})
        self.last_request_id = body.get("id")
        self.response_model = body.get("model")
        return AgentTurn.model_validate_json(body["choices"][0]["message"]["content"])
