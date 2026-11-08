from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

FactValue = str | int | bool


class StrictSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class AssetInput(StrictSchema):
    name: str = Field(min_length=1, max_length=120)
    product: str = Field(min_length=1, max_length=120)
    version: str = Field(min_length=1, max_length=80)


class CaseCreate(StrictSchema):
    cve_id: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=32)
    assets: list[AssetInput] = Field(min_length=1, max_length=100)
    deployment_facts: dict[str, FactValue] = Field(default_factory=dict, max_length=30)
    operational_constraints: dict[str, FactValue] = Field(default_factory=dict, max_length=30)

    @field_validator("deployment_facts", "operational_constraints")
    @classmethod
    def bound_facts(cls, facts: dict[str, FactValue]) -> dict[str, FactValue]:
        for key, value in facts.items():
            if not key or len(key) > 64:
                raise ValueError("Fact names must contain 1 to 64 characters")
            if isinstance(value, str) and len(value) > 500:
                raise ValueError("Text facts must contain at most 500 characters")
            if isinstance(value, int) and abs(value) > 1_000_000:
                raise ValueError("Numeric facts must be within one million")
        return facts


class CaseRead(CaseCreate):
    id: UUID
    created_at: datetime
