from pathlib import Path

from cti.db import repository as repo
from cti.db.connection import get_connection, init_db
from cti.llm.base import LLMOutputValidationError, LLMResponse
from cti.llm.schemas import FindingLLMOutput, Severity
from cti.subagents.endpoint_agent import analyze_endpoint_file, parse_sysmon_file

DATA_DIR = Path(__file__).parent.parent / "data"


class _FakeBackend:
    name = "fake"

    def __init__(self, outputs: list) -> None:
        self._outputs = list(outputs)
        self.calls: list[dict] = []

    def complete(self, *, system, user, response_schema=None, max_tokens=1024) -> LLMResponse:
        self.calls.append({"system": system, "user": user, "response_schema": response_schema})
        output = self._outputs.pop(0)
        if isinstance(output, Exception):
            raise output
        return LLMResponse(
            text=output.model_dump_json(),
            parsed=output,
            raw={},
            backend=self.name,
            model="fake-model",
        )


def test_parse_sysmon_file() -> None:
    events = parse_sysmon_file(DATA_DIR / "sysmon_sample.json")

    assert len(events) == 3
    assert events[1].dest_ip == "198.51.100.44"


def test_deterministic_ioc_match_works_without_any_llm_backend(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        repo.upsert_indicator(
            conn,
            source_id=None,
            ioc_type="ip",
            ioc_value="198.51.100.44",
            normalized_value="198.51.100.44",
            confidence=90,
        )
    finally:
        conn.close()

    result = analyze_endpoint_file(DATA_DIR / "sysmon_sample.json", db_path, backend=None)

    assert result["events"] == 3
    assert result["deterministic_findings"] == 1
    assert result["llm_findings"] == 0


def test_llm_path_persists_finding_when_backend_configured(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        repo.upsert_indicator(
            conn,
            source_id=None,
            ioc_type="ip",
            ioc_value="198.51.100.44",
            normalized_value="198.51.100.44",
            confidence=90,
        )
    finally:
        conn.close()

    fake_output = FindingLLMOutput(
        severity=Severity.high,
        confidence=85,
        summary="Unusual port connection to an unrecognized host",
        matched_indicator_value=None,
    )
    backend = _FakeBackend([fake_output])

    result = analyze_endpoint_file(DATA_DIR / "sysmon_sample.json", db_path, backend=backend)

    assert result["deterministic_findings"] == 1
    assert result["llm_findings"] == 1
    # only the one "interesting" (unmatched, unusual-port) event should trigger a call
    assert len(backend.calls) == 1

    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM endpoint_findings WHERE finding_type = 'anomaly'"
        ).fetchone()
    finally:
        conn.close()
    assert row["severity"] == "high"
    assert row["confidence"] == 85
    assert row["model_backend"] == "fake"


def test_llm_failure_is_skipped_gracefully(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    init_db(db_path)

    backend = _FakeBackend([LLMOutputValidationError("invalid output")])

    result = analyze_endpoint_file(DATA_DIR / "sysmon_sample.json", db_path, backend=backend)

    assert result["events"] == 3
    assert result["llm_findings"] == 0
