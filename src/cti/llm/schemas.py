from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class FindingLLMOutput(BaseModel):
    """Structured output the endpoint/cloud subagents ask LLM backends to produce."""

    severity: Severity
    confidence: int = Field(ge=0, le=100)
    summary: str
    matched_indicator_value: str | None = None
