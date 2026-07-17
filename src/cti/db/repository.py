"""Parameterized data-access layer. This is the only module that builds SQL strings.

All queries use `?` placeholders exclusively — never string-interpolate values into SQL,
since indicators/events originate from untrusted external files (TI feeds, telemetry).
"""

import sqlite3
from typing import Any


def insert_source(
    conn: sqlite3.Connection,
    *,
    source_type: str,
    origin: str,
    ingested_at: str,
    metadata_json: str | None = None,
) -> int:
    cur = conn.execute(
        "INSERT INTO sources (source_type, origin, ingested_at, metadata_json) "
        "VALUES (?, ?, ?, ?)",
        (source_type, origin, ingested_at, metadata_json),
    )
    conn.commit()
    return cur.lastrowid


def upsert_indicator(
    conn: sqlite3.Connection,
    *,
    source_id: int | None,
    ioc_type: str,
    ioc_value: str,
    normalized_value: str,
    first_seen: str | None = None,
    last_seen: str | None = None,
    confidence: int = 50,
    tlp: str | None = None,
    tags_json: str | None = None,
    description: str | None = None,
    raw_json: str | None = None,
) -> int:
    cur = conn.execute(
        """
        INSERT INTO indicators (
            source_id, ioc_type, ioc_value, normalized_value,
            first_seen, last_seen, confidence, tlp, tags_json, description, raw_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(ioc_type, normalized_value) DO UPDATE SET
            last_seen = excluded.last_seen,
            confidence = MAX(indicators.confidence, excluded.confidence),
            tags_json = COALESCE(excluded.tags_json, indicators.tags_json),
            description = COALESCE(excluded.description, indicators.description),
            raw_json = COALESCE(excluded.raw_json, indicators.raw_json)
        """,
        (
            source_id,
            ioc_type,
            ioc_value,
            normalized_value,
            first_seen,
            last_seen,
            confidence,
            tlp,
            tags_json,
            description,
            raw_json,
        ),
    )
    conn.commit()
    row = conn.execute(
        "SELECT id FROM indicators WHERE ioc_type = ? AND normalized_value = ?",
        (ioc_type, normalized_value),
    ).fetchone()
    return row["id"]


def get_indicator(
    conn: sqlite3.Connection, *, ioc_type: str, normalized_value: str
) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM indicators WHERE ioc_type = ? AND normalized_value = ?",
        (ioc_type, normalized_value),
    ).fetchone()


def get_indicator_by_id(conn: sqlite3.Connection, indicator_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM indicators WHERE id = ?", (indicator_id,)
    ).fetchone()


def insert_endpoint_event(conn: sqlite3.Connection, **fields: Any) -> int:
    columns = (
        "source_id",
        "host",
        "event_type",
        "timestamp",
        "process_name",
        "process_hash",
        "parent_process",
        "dest_ip",
        "dest_port",
        "domain",
        "user",
        "raw_json",
    )
    values = tuple(fields.get(c) for c in columns)
    placeholders = ", ".join("?" for _ in columns)
    cur = conn.execute(
        f"INSERT INTO endpoint_events ({', '.join(columns)}) VALUES ({placeholders})",
        values,
    )
    conn.commit()
    return cur.lastrowid


def get_endpoint_event(conn: sqlite3.Connection, event_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM endpoint_events WHERE id = ?", (event_id,)
    ).fetchone()


def insert_cloud_event(conn: sqlite3.Connection, **fields: Any) -> int:
    columns = (
        "source_id",
        "provider",
        "event_name",
        "timestamp",
        "actor",
        "source_ip",
        "resource",
        "region",
        "raw_json",
    )
    values = tuple(fields.get(c) for c in columns)
    placeholders = ", ".join("?" for _ in columns)
    cur = conn.execute(
        f"INSERT INTO cloud_events ({', '.join(columns)}) VALUES ({placeholders})",
        values,
    )
    conn.commit()
    return cur.lastrowid


def get_cloud_event(conn: sqlite3.Connection, event_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM cloud_events WHERE id = ?", (event_id,)).fetchone()


def insert_endpoint_finding(conn: sqlite3.Connection, **fields: Any) -> int:
    columns = (
        "event_id",
        "finding_type",
        "severity",
        "confidence",
        "summary",
        "details_json",
        "matched_indicator_id",
        "model_backend",
        "model_name",
        "created_at",
    )
    values = tuple(fields.get(c) for c in columns)
    placeholders = ", ".join("?" for _ in columns)
    cur = conn.execute(
        f"INSERT INTO endpoint_findings ({', '.join(columns)}) VALUES ({placeholders})",
        values,
    )
    conn.commit()
    return cur.lastrowid


def insert_cloud_finding(conn: sqlite3.Connection, **fields: Any) -> int:
    columns = (
        "event_id",
        "finding_type",
        "severity",
        "confidence",
        "summary",
        "details_json",
        "matched_indicator_id",
        "model_backend",
        "model_name",
        "created_at",
    )
    values = tuple(fields.get(c) for c in columns)
    placeholders = ", ".join("?" for _ in columns)
    cur = conn.execute(
        f"INSERT INTO cloud_findings ({', '.join(columns)}) VALUES ({placeholders})",
        values,
    )
    conn.commit()
    return cur.lastrowid


def list_endpoint_findings_with_timestamps(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        """
        SELECT ef.*, ee.timestamp AS event_timestamp, ee.host AS event_host
        FROM endpoint_findings ef
        JOIN endpoint_events ee ON ef.event_id = ee.id
        WHERE ef.matched_indicator_id IS NOT NULL
        """
    ).fetchall()


def list_cloud_findings_with_timestamps(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        """
        SELECT cf.*, ce.timestamp AS event_timestamp, ce.actor AS event_actor
        FROM cloud_findings cf
        JOIN cloud_events ce ON cf.event_id = ce.id
        WHERE cf.matched_indicator_id IS NOT NULL
        """
    ).fetchall()


def list_correlations(
    conn: sqlite3.Connection, *, min_score: float = 0.0, limit: int | None = None
) -> list[sqlite3.Row]:
    query = "SELECT * FROM correlations WHERE score >= ? ORDER BY score DESC"
    params: list[Any] = [min_score]
    if limit is not None:
        query += " LIMIT ?"
        params.append(limit)
    return conn.execute(query, params).fetchall()


def insert_correlation(conn: sqlite3.Connection, **fields: Any) -> int:
    columns = (
        "indicator_id",
        "endpoint_finding_id",
        "cloud_finding_id",
        "match_basis",
        "score",
        "severity",
        "summary",
        "created_at",
    )
    values = tuple(fields.get(c) for c in columns)
    placeholders = ", ".join("?" for _ in columns)
    cur = conn.execute(
        f"INSERT INTO correlations ({', '.join(columns)}) VALUES ({placeholders})",
        values,
    )
    conn.commit()
    return cur.lastrowid
