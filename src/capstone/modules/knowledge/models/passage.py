from pydantic import Field

from capstone.core.models import StrictModel


class Passage(StrictModel):
    id: str
    tenant_id: str
    source: str
    date: str
    version: str
    text: str
    embedding: list[float] = Field(default_factory=list)
    embedding_model: str = ""
    scope: str = ""
    embedding_dimensions: int | None = None


class IngestRequest(StrictModel):
    root_id: str
    path: str
    case_id: str | None = None


class EvidenceText(StrictModel):
    label: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    text: str = Field(min_length=1, max_length=24_000)
