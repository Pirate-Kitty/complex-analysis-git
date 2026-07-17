from pydantic import BaseModel


class CloudEvent(BaseModel):
    provider: str | None = None  # aws|azure|gcp
    event_name: str | None = None
    timestamp: str | None = None
    actor: str | None = None
    source_ip: str | None = None
    resource: str | None = None
    region: str | None = None
    raw: dict = {}


class CloudFinding(BaseModel):
    event_id: int
    finding_type: str  # anomaly|ioc_match|suspicious_behavior
    severity: str  # low|medium|high|critical
    confidence: int
    summary: str
    matched_indicator_id: int | None = None
    model_backend: str | None = None
    model_name: str | None = None
    created_at: str | None = None
