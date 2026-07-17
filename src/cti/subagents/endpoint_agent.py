"""Endpoint telemetry ingestion + hybrid deterministic/LLM anomaly-and-IOC-match subagent.

Pipeline: parse -> persist events -> deterministic IOC join (no LLM needed) ->
heuristic filter for "interesting" events -> LLM review of flagged events -> persist
findings. LLM failures are caught and logged, never abort the run.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from cti.db import repository as repo
from cti.db.connection import get_connection, init_db
from cti.llm.base import LLMBackend, LLMOutputValidationError
from cti.llm.schemas import FindingLLMOutput
from cti.models.endpoint import EndpointEvent
from cti.utils.ioc import infer_ioc_type, normalize_value
from cti.utils.redact import redact_dict

logger = logging.getLogger(__name__)

_COMMON_PORTS = {80, 443, 53, 22, 3389, 445, 8080}
_SUSPICIOUS_PARENTS = {"winword.exe", "excel.exe", "outlook.exe", "explorer.exe"}
_SUSPICIOUS_CHILDREN = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe"}

_PROMPT_PATH = Path(__file__).parent / "prompts" / "endpoint_prompt.md"

_HASH_TYPES = ("hash_sha256", "hash_sha1", "hash_md5")


def parse_sysmon_file(file_path: str | Path) -> list[EndpointEvent]:
    """Parse a JSON file containing a top-level array of Sysmon-like endpoint events."""
    with open(file_path, encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise ValueError(f"{file_path}: expected a top-level JSON array of endpoint events")

    known_fields = set(EndpointEvent.model_fields) - {"raw"}
    events: list[EndpointEvent] = []
    for raw in data:
        if not isinstance(raw, dict):
            logger.warning("Skipping malformed event in %s: not a JSON object", file_path)
            continue
        fields = {k: v for k, v in raw.items() if k in known_fields}
        events.append(EndpointEvent(**fields, raw=raw))

    return events


def _is_interesting(event: EndpointEvent) -> bool:
    """Cheap heuristic: is this event worth spending an LLM call on?"""
    if event.dest_port is not None and event.dest_port not in _COMMON_PORTS:
        return True
    if (
        event.parent_process
        and event.process_name
        and event.parent_process.lower() in _SUSPICIOUS_PARENTS
        and event.process_name.lower() in _SUSPICIOUS_CHILDREN
    ):
        return True
    return False


def _deterministic_match(conn, event_id: int, event: EndpointEvent) -> int | None:
    """Join event's IOC-bearing fields against known indicators. Returns finding_id if matched."""
    candidates: list[tuple[str, str]] = []
    if event.process_hash:
        candidates.extend((hash_type, event.process_hash) for hash_type in _HASH_TYPES)
    if event.dest_ip:
        candidates.append(("ip", event.dest_ip))
    if event.domain:
        candidates.append(("domain", event.domain))

    for ioc_type, value in candidates:
        indicator = repo.get_indicator(
            conn, ioc_type=ioc_type, normalized_value=normalize_value(value)
        )
        if indicator:
            return repo.insert_endpoint_finding(
                conn,
                event_id=event_id,
                finding_type="ioc_match",
                severity="high",
                confidence=indicator["confidence"],
                summary=f"Event matched known {ioc_type} indicator: {value}",
                matched_indicator_id=indicator["id"],
                model_backend=None,
                model_name=None,
                created_at=datetime.now(timezone.utc).isoformat(),
            )
    return None


def _llm_review(conn, event_id: int, event: EndpointEvent, backend: LLMBackend) -> int | None:
    system_prompt = _PROMPT_PATH.read_text()
    fields = event.model_dump(exclude={"raw"})

    logger.info("Reviewing endpoint event %s: %s", event_id, redact_dict(fields))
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

    return repo.insert_endpoint_finding(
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


def analyze_endpoint_file(
    file_path: str | Path, db_path: str, backend: LLMBackend | None = None
) -> dict[str, int]:
    init_db(db_path)
    events = parse_sysmon_file(file_path)

    conn = get_connection(db_path)
    try:
        source_id = repo.insert_source(
            conn,
            source_type="sysmon",
            origin=str(file_path),
            ingested_at=datetime.now(timezone.utc).isoformat(),
        )

        deterministic_findings = 0
        llm_findings = 0
        for event in events:
            event_id = repo.insert_endpoint_event(
                conn,
                source_id=source_id,
                host=event.host,
                event_type=event.event_type,
                timestamp=event.timestamp,
                process_name=event.process_name,
                process_hash=event.process_hash,
                parent_process=event.parent_process,
                dest_ip=event.dest_ip,
                dest_port=event.dest_port,
                domain=event.domain,
                user=event.user,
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
