from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, StringConstraints

from capstone.core.models import StrictModel

CVEId = Annotated[str, StringConstraints(pattern=r"^CVE-\d{4}-\d{4,}$", max_length=32)]
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Minutes = Annotated[int, Field(strict=True, ge=0, le=525_600)]
Replicas = Annotated[int, Field(strict=True, ge=0, le=10_000)]


class Asset(StrictModel):
    product: Label
    version: Label
    configuration: str = Field(default="", max_length=2000)


class Constraints(StrictModel):
    minimum_healthy_replicas: Replicas | None = None
    containment_deadline_minutes: Minutes | None = None
    patch_deadline_minutes: Minutes | None = None
    rollback_required: bool | None = None


class CVECaseInput(StrictModel):
    cve_id: CVEId
    assets: list[Asset] = Field(min_length=1, max_length=50)
    constraints: Constraints = Field(default_factory=Constraints)
    approved_notion_pages: list[UUID] = Field(default_factory=list, max_length=30)


class Rollout(StrictModel):
    minimum_healthy_replicas: Replicas | None = None
    containment_minutes: Minutes | None = None
    patch_complete_minutes: Minutes | None = None
    rollback_plan: str | None = Field(default=None, min_length=1, max_length=2000)


class AssuranceCheck(StrictModel):
    id: str
    status: Literal["pass", "fail", "missing_information"]
    reason: str
