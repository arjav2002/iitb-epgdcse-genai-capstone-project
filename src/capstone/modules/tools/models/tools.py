from dataclasses import dataclass

from pydantic import Field, JsonValue

from capstone.core.models import StrictModel
from capstone.modules.deliberation.models.decision import DecisionPayload, Option


class ToolFailure(StrictModel):
    code: str
    message: str
    retryable: bool = False


class ToolResult(StrictModel):
    data: JsonValue = None
    error: ToolFailure | None = None


class ReadFile(StrictModel):
    root_id: str
    path: str = Field(min_length=1, max_length=1000)


class Search(StrictModel):
    query: str = Field(min_length=1, max_length=4000)
    limit: int = Field(default=5, ge=1, le=20)


class GetPassage(StrictModel):
    passage_id: str


class Query(StrictModel):
    query_name: str
    parameters: dict[str, JsonValue] = Field(default_factory=dict)
    limit: int = Field(default=20, ge=1, le=100)


class Check(StrictModel):
    options: list[Option] = Field(min_length=1, max_length=8)


class Calculate(StrictModel):
    amount: str = Field(max_length=100)
    quantity: str = Field(max_length=100)
    currency: str = Field(min_length=1, max_length=20)
    period: str = Field(min_length=1, max_length=100)


class Record(StrictModel):
    payload: DecisionPayload
    approval_token: str = Field(min_length=1, max_length=2048)


@dataclass(frozen=True)
class ToolSpec:
    server: str
    name: str
    mode: str
    schema: type[StrictModel]
