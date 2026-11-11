"""Run settings. Each field can be set by an environment variable with the upper-case name."""

import os
from dataclasses import dataclass, fields


@dataclass(kw_only=True)
class Context:
    model: str = "nvidia/nemotron-3.5-super-vl:free"
    max_tokens: int = 8000
    model_calls_per_step: int = 10
    calls_per_tool_per_step: int = 6
    max_revision_rounds: int = 2
    exclude_dirs: str = "node_modules,vendor"

    def __post_init__(self) -> None:
        for field in fields(self):
            if getattr(self, field.name) == field.default and field.name.upper() in os.environ:
                setattr(self, field.name, type(field.default)(os.environ[field.name.upper()]))
