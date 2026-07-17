"""Cloud audit log ingestion + hybrid deterministic/LLM anomaly-and-IOC-match subagent.

Same pipeline shape as subagents/endpoint_agent.py: parse -> persist events ->
deterministic IOC join (source_ip only) -> heuristic filter -> LLM review of flagged
events -> persist findings. LLM failures are caught and logged, never abort the run.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from cti.db import repository as repo
from cti.db.connection import get_connection, init_db
from cti.llm.base import LLMBackend, LLMOutputValidationError
from cti.llm.schemas import FindingLLMOutput
from cti.models.cloud import CloudEvent
from cti.utils.ioc import infer_ioc_type, normalize_value
from cti.utils.redact import redact_dict

logger = logging.getLogger(__name__)

_SENSITIVE_ACTIONS = {
    "assumerole",
    "createaccesskey",
    "putuserpolicy",
    "attachuserpolicy",
    "createuser",
    "deletetrail",
    "stoplogging",
}
_COMMON_REGIONS = {"us-east-1", "us-west-2", "eu-west-1"}

_PROMPT_PATH = Path(__file__).parent / "prompts" / "cloud_prompt.md"


def parse_cloudtrail_file(
    file_path: str | Path, default_provider: str = "aws"
) -> list[CloudEvent]:
    """Parse a JSON file containing a top-level array of CloudTrail-style events."""
    with open(file_path, encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise ValueError(f"{file_path}: expected a top-level JSON array of cloud events")

    known_fields = set(CloudEvent.model_fields) - {"raw"}
    events: list[CloudEvent] = []
    for raw in data:
        if not isinstance(raw, dict):
            logger.warning("Skipping malformed event in %s: not a JSON object", file_path)
            continue
        fields = {k: v for k, v in raw.items() if k in known_fields}
        fields.setdefault("provider", default_provider)
        events.append(CloudEvent(**fields, raw=raw))

    return events


def _is_interesting(event: CloudEvent) -> bool:
    """Cheap heuristic: is this event worth spending an LLM call on?"""
    if event.event_name and event.event_name.lower() in _SENSITIVE_ACTIONS:
        return True
    if event.region and event.region.lower() not in _COMMON_REGIONS:
        return True
    return False


def _deterministic_match(conn, event_id: int, event: CloudEvent) -> int | None:
    """Join event's source_ip against known ip indicators."""
    if not event.source_ip:
        return None

    indicator = repo.get_indicator(
        conn, ioc_type="ip", normalized_value=normalize_value(event.source_ip)
    )
    if indicator:
        return repo.insert_cloud_finding(
            conn,
            event_id=event_id,
            finding_type="ioc_match",
            severity="high",
            confidence=indicator["confidence"],
            summary=f"Event matched known ip indicator: {event.source_ip}",
            matched_indicator_id=indicator["id"],
            model_backend=None,
            model_name=None,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
    return None


def _llm_review(conn, event_id: int, event: CloudEvent, backend: LLMBackend) -> int | None:
    system_prompt = _PROMPT_PATH.read_text()
    fields = event.model_dump(exclude={"raw"})

    logger.info("Reviewing cloud event %s: %s", event_id, redact_dict(fields))
    logger.debug("Full raw event %s: %s", event_id, event.raw)

    try:
        response = backend.complete(
            system=system_prompt, user=json.dumps(fields), response_schema=FindingLLMOutput
        )
    except LLMOutputValidationError as exc:
        logger.warning("Skipping LLM review for event %s: %s", event_id, exc)
        return None

    output: FindingLLMOutput = response.parsed

    matched_indicator_id = None
    if output.matched_indicator_value:
        indicator = repo.get_indicator(
            conn,
            ioc_type=infer_ioc_type(output.matched_indicator_value),
            normalized_value=normalize_value(output.matched_indicator_value),
        )
        if indicator:
            matched_indicator_id = indicator["id"]

    return repo.insert_cloud_finding(
        conn,
        event_id=event_id,
        finding_type="anomaly",
        severity=output.severity.value,
        confidence=output.confidence,
        summary=output.summary,
        matched_indicator_id=matched_indicator_id,
        model_backend=response.backend,
        model_name=response.model,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


def analyze_cloud_file(
    file_path: str | Path,
    db_path: str,
    provider: str = "aws",
    backend: LLMBackend | None = None,
) -> dict[str, int]:
    init_db(db_path)
    events = parse_cloudtrail_file(file_path, default_provider=provider)

    conn = get_connection(db_path)
    try:
        source_id = repo.insert_source(
            conn,
            source_type=provider,
            origin=str(file_path),
            ingested_at=datetime.now(timezone.utc).isoformat(),
        )

        deterministic_findings = 0
        llm_findings = 0
        for event in events:
            event_id = repo.insert_cloud_event(
                conn,
                source_id=source_id,
                provider=event.provider,
                event_name=event.event_name,
                timestamp=event.timestamp,
                actor=event.actor,
                source_ip=event.source_ip,
                resource=event.resource,
                region=event.region,
                raw_json=json.dumps(event.raw),
            )

            if _deterministic_match(conn, event_id, event) is not None:
                deterministic_findings += 1
                continue

            if backend is not None and _is_interesting(event):
                if _llm_review(conn, event_id, event, backend) is not None:
                    llm_findings += 1
    finally:
        conn.close()

    return {
        "events": len(events),
        "deterministic_findings": deterministic_findings,
        "llm_findings": llm_findings,
    }
