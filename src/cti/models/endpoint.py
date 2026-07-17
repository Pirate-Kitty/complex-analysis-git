from pydantic import BaseModel


class EndpointEvent(BaseModel):
    host: str | None = None
    event_type: str | None = None  # process_create|network_connect|file_write|...
    timestamp: str | None = None
    process_name: str | None = None
    process_hash: str | None = None
    parent_process: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    domain: str | None = None
    user: str | None = None
    raw: dict = {}


class EndpointFinding(BaseModel):
    event_id: int
    finding_type: str  # anomaly|ioc_match|suspicious_behavior
    severity: str  # low|medium|high|critical
    confidence: int
    summary: str
    matched_indicator_id: int | None = None
    model_backend: str | None = None
    model_name: str | None = None
    created_at: str | None = None
