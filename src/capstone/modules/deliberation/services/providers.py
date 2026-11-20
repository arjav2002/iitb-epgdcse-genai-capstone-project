import json
import logging
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

import httpx
from pydantic import ValidationError

from capstone.core.config import Settings
from capstone.core.security import DomainError
from capstone.modules.deliberation.models.decision import AgentResult, AgentTurn, Citation, Claim
from capstone.modules.deliberation.services.citations import (
    EVIDENCE_INSTRUCTIONS,
    EvidenceReferences,
)

logger = logging.getLogger(__name__)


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
        self.usage = {}
        self.last_request_id = None
        self.response_model = None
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
        references = EvidenceReferences(context["evidence"]) if settings.cve_tools else None
        prompt_context = references.prompt_context(context) if references is not None else context
        if references is not None:
            prompt += "\n" + EVIDENCE_INSTRUCTIONS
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
                    + json.dumps(prompt_context, ensure_ascii=True, allow_nan=False)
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
                        "schema": references.response_schema()
                        if references is not None
                        else AgentTurn.model_json_schema(),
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
        try:
            reply = response.json()
        except ValueError:
            raise DomainError("INVALID_MODEL_RESPONSE", "The model response is not JSON.") from None
        if not isinstance(reply, dict):
            raise DomainError("INVALID_MODEL_RESPONSE", "The model response is not an object.")
        usage = reply.get("usage")
        self.usage = usage if isinstance(usage, dict) else {}
        self.last_request_id = reply.get("id")
        self.response_model = reply.get("model")
        logger.info(
            "OpenRouter response id=%s model=%s usage=%s",
            self.last_request_id,
            self.response_model or agent.model,
            self.usage,
        )
        try:
            result = AgentTurn.model_validate_json(reply["choices"][0]["message"]["content"])
        except ValidationError as error:
            logger.warning(
                "OpenRouter response %s failed validation: %s",
                self.last_request_id,
                [
                    (issue["type"], tuple(part for part in issue["loc"] if isinstance(part, int)))
                    for issue in error.errors(
                        include_url=False, include_context=False, include_input=False
                    )
                ],
            )
            raise DomainError(
                "INVALID_MODEL_RESPONSE",
                "Return a single final result or tool call. Each claim needs a valid citation "
                "or explicit evidence_gap=true.",
            ) from None
        except (KeyError, IndexError, TypeError):
            raise DomainError(
                "INVALID_MODEL_RESPONSE",
                "The model response did not contain a structured reply.",
            ) from None
        return references.resolve(result) if references is not None else result
