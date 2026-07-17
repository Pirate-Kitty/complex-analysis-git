import sqlite3
from pathlib import Path

import pytest

from cti.db import repository as repo
from cti.db.connection import get_connection, init_db


@pytest.fixture
def conn(tmp_path: Path) -> sqlite3.Connection:
    db_path = tmp_path / "test.db"
    init_db(db_path)
    connection = get_connection(db_path)
    yield connection
    connection.close()


def test_insert_source_round_trip(conn: sqlite3.Connection) -> None:
    source_id = repo.insert_source(
        conn, source_type="json", origin="indicators.json", ingested_at="2026-07-17T00:00:00Z"
    )

    row = conn.execute("SELECT * FROM sources WHERE id = ?", (source_id,)).fetchone()
    assert row["source_type"] == "json"
    assert row["origin"] == "indicators.json"


def test_upsert_indicator_inserts_new_row(conn: sqlite3.Connection) -> None:
    indicator_id = repo.upsert_indicator(
        conn,
        source_id=None,
        ioc_type="ip",
        ioc_value="198.51.100.10",
        normalized_value="198.51.100.10",
        confidence=40,
        last_seen="2026-07-01T00:00:00Z",
    )

    row = repo.get_indicator_by_id(conn, indicator_id)
    assert row["ioc_type"] == "ip"
    assert row["confidence"] == 40


def test_upsert_indicator_dedupes_and_takes_max_confidence(conn: sqlite3.Connection) -> None:
    first_id = repo.upsert_indicator(
        conn,
        source_id=None,
        ioc_type="domain",
        ioc_value="EXAMPLE.com",
        normalized_value="example.com",
        confidence=30,
        last_seen="2026-07-01T00:00:00Z",
    )

    second_id = repo.upsert_indicator(
        conn,
        source_id=None,
        ioc_type="domain",
        ioc_value="example.com",
        normalized_value="example.com",
        confidence=80,
        last_seen="2026-07-10T00:00:00Z",
    )

    assert first_id == second_id

    row = repo.get_indicator_by_id(conn, first_id)
    assert row["confidence"] == 80
    assert row["last_seen"] == "2026-07-10T00:00:00Z"

    count = conn.execute(
        "SELECT COUNT(*) AS n FROM indicators WHERE ioc_type = 'domain' AND normalized_value = 'example.com'"
    ).fetchone()["n"]
    assert count == 1


def test_endpoint_event_round_trip(conn: sqlite3.Connection) -> None:
    event_id = repo.insert_endpoint_event(
        conn,
        host="host-01",
        event_type="network_connect",
        timestamp="2026-07-17T00:00:00Z",
        dest_ip="198.51.100.10",
        dest_port=443,
        process_name="curl.exe",
    )

    row = repo.get_endpoint_event(conn, event_id)
    assert row["host"] == "host-01"
    assert row["dest_ip"] == "198.51.100.10"


def test_cloud_event_round_trip(conn: sqlite3.Connection) -> None:
    event_id = repo.insert_cloud_event(
        conn,
        provider="aws",
        event_name="AssumeRole",
        timestamp="2026-07-17T00:00:00Z",
        actor="arn:aws:iam::123456789012:user/example",
        source_ip="198.51.100.10",
    )

    row = repo.get_cloud_event(conn, event_id)
    assert row["provider"] == "aws"
    assert row["event_name"] == "AssumeRole"


def test_endpoint_finding_and_correlation_round_trip(conn: sqlite3.Connection) -> None:
    indicator_id = repo.upsert_indicator(
        conn,
        source_id=None,
        ioc_type="ip",
        ioc_value="198.51.100.10",
        normalized_value="198.51.100.10",
    )
    event_id = repo.insert_endpoint_event(
        conn, host="host-01", event_type="network_connect", dest_ip="198.51.100.10"
    )
    finding_id = repo.insert_endpoint_finding(
        conn,
        event_id=event_id,
        finding_type="ioc_match",
        severity="high",
        confidence=90,
        summary="Connection to known-bad IP",
        matched_indicator_id=indicator_id,
    )

    correlation_id = repo.insert_correlation(
        conn,
        indicator_id=indicator_id,
        endpoint_finding_id=finding_id,
        cloud_finding_id=None,
        match_basis="ioc_value",
        score=0.5,
        severity="high",
        summary="Endpoint-only IOC match",
    )

    row = conn.execute(
        "SELECT * FROM correlations WHERE id = ?", (correlation_id,)
    ).fetchone()
    assert row["indicator_id"] == indicator_id
    assert row["endpoint_finding_id"] == finding_id
    assert row["cloud_finding_id"] is None
