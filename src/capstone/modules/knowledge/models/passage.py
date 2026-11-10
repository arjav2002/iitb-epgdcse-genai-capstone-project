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


class IngestRequest(StrictModel):
    root_id: str
    path: str
