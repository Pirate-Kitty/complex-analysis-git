from pydantic import BaseModel


class CorrelatedFinding(BaseModel):
    indicator_id: int
    endpoint_finding_id: int | None = None
    cloud_finding_id: int | None = None
    match_basis: str  # ioc_value|both (both = ioc_value + time proximity)
    score: float
    severity: str
    summary: str
    created_at: str | None = None
