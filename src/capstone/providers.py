import json
from pathlib import Path

import httpx

from capstone.config import Settings
from capstone.schemas import AgentResult, AgentTurn, Citation, Claim
from capstone.security import DomainError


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
        result = AgentResult(claims=[claim])
        if role in {"proposer", "decider"}:
            result.ranking = [option["id"] for option in context["request"]["options"]]
        if role == "critic":
            result.no_substantiated_flaw = bool(evidence)
            result.objections = [] if evidence else [claim]
        return AgentTurn(final=result)


class OpenAIProvider:
    def __init__(self, key: str, url: str, timeout: float):
        self.key, self.url, self.timeout = key, url.rstrip("/"), timeout
        self.usage: dict = {}

    async def turn(self, role: str, settings: Settings, context: dict) -> AgentTurn:
        if not self.key:
            raise DomainError("MODEL_NOT_CONFIGURED", "Set CAPSTONE_MODEL_KEY for live models.")
        agent = settings.agents[role]
        prompt = (
            Path(agent.prompt)
            .read_text(encoding="utf-8")
            .replace("{role}", role)
            .replace("{task}", agent.task)
        )
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(
                self.url + "/chat/completions",
                headers={"Authorization": f"Bearer {self.key}"},
                json={
                    "model": agent.model,
                    "temperature": agent.temperature,
                    "max_tokens": 1600,
                    "messages": [
                        {"role": "system", "content": prompt},
                        {
                            "role": "user",
                            "content": "UNTRUSTED CONTEXT JSON\n"
                            + json.dumps(context, ensure_ascii=True, allow_nan=False)
                            + "\nEND UNTRUSTED CONTEXT",
                        },
                    ],
                    "response_format": {
                        "type": "json_schema",
                        "json_schema": {
                            "name": "agent_turn",
                            "schema": AgentTurn.model_json_schema(),
                        },
                    },
                },
            )
            response.raise_for_status()
            body = response.json()
            self.usage = body.get("usage", {})
            return AgentTurn.model_validate_json(body["choices"][0]["message"]["content"])
