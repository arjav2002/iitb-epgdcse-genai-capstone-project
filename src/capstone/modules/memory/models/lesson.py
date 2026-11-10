from pydantic import Field

from capstone.core.models import StrictModel


class LessonRequest(StrictModel):
    text: str = Field(min_length=1, max_length=2000)
    conditions: dict[str, str] = Field(min_length=1)
    source_case: str


class LessonReview(StrictModel):
    approve: bool
    reason: str = Field(min_length=1, max_length=1000)
