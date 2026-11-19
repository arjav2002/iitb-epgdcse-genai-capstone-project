from capstone.core.models import StrictModel
from capstone.modules.deliberation.models.decision import DecisionRequest


class LabeledCase(StrictModel):
    id: str
    split: str
    family: str
    input: DecisionRequest
    expected_status: str
