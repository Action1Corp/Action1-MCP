"""Public failure categories and recovery dispositions."""

from typing import Literal

from pydantic import BaseModel, Field, model_validator

FailureCategory = Literal[
    "caller_input",
    "authentication",
    "authorization",
    "not_found",
    "ambiguous",
    "upstream_contract",
    "upstream_request",
    "rate_limited",
    "upstream_unavailable",
    "readiness",
]


class FailureDisposition(BaseModel):
    category: FailureCategory
    retryable: Literal[True] | None = None
    retry_after: float | None = Field(default=None, ge=0)
    terminal: Literal[True] | None = None

    @model_validator(mode="after")
    def validate_single_disposition(self) -> FailureDisposition:
        recovery_values = (self.retryable, self.retry_after, self.terminal)
        if sum(value is not None for value in recovery_values) != 1:
            raise ValueError("failure disposition must contain exactly one recovery field")
        return self
