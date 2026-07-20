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


class ExtractedIOC(BaseModel):
    """One indicator of compromise pulled from report text."""

    ioc_type: str
    ioc_value: str
    context: str | None = None


class AttackMapping(BaseModel):
    """One ATT&CK technique the report's described behavior maps to.

    `technique_id` is regex-validated for shape only; membership in the
    vendored taxonomy (`subagents/attack_taxonomy.py`) is enforced separately
    by the caller as defense in depth.
    """

    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    technique_name: str
    tactic: str | None = None
    confidence: int = Field(ge=0, le=100)
    rationale: str


class SimulationStep(BaseModel):
    """One proposed simulation/detection step for a mapped technique."""

    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    description: str
    detection_idea: str


class ReportAnalysisLLMOutput(BaseModel):
    """Structured output for `cti ingest-ti-url`'s single report-analysis LLM call."""

    summary: str
    iocs: list[ExtractedIOC] = []
    attack_mappings: list[AttackMapping] = []
    simulation_plan: list[SimulationStep] = []
