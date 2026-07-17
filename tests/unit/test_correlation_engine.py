from pathlib import Path

from cti.correlation.engine import run_correlation
from cti.correlation.scoring import compute_score, max_severity, severity_weight
from cti.db import repository as repo
from cti.db.connection import get_connection, init_db


def test_severity_weight_and_max_severity() -> None:
    assert severity_weight("low") == 0.25
    assert severity_weight("critical") == 1.0
    assert max_severity("low", "high") == "high"
    assert max_severity("critical", None) == "critical"
    assert max_severity(None, None) == "low"


def test_compute_score_rewards_confidence_severity_and_window() -> None:
    high_everything = compute_score(
        indicator_confidence=100,
        endpoint_severity="critical",
        cloud_severity="critical",
        within_window=True,
        endpoint_confidence=100,
        cloud_confidence=100,
    )
    low_everything = compute_score(
        indicator_confidence=0,
        endpoint_severity="low",
        cloud_severity="low",
        within_window=False,
        endpoint_confidence=0,
        cloud_confidence=0,
    )
    assert high_everything > low_everything
    assert high_everything == 1.0


def _seed_indicator(conn, value: str, confidence: int = 90) -> int:
    return repo.upsert_indicator(
        conn,
        source_id=None,
        ioc_type="ip",
        ioc_value=value,
        normalized_value=value,
        confidence=confidence,
    )


def _seed_endpoint_finding(conn, indicator_id: int, timestamp: str, severity: str = "high", confidence: int = 80) -> int:
    event_id = repo.insert_endpoint_event(
        conn, host="HOST-01", event_type="network_connect", timestamp=timestamp
    )
    return repo.insert_endpoint_finding(
        conn,
        event_id=event_id,
        finding_type="ioc_match",
        severity=severity,
        confidence=confidence,
        summary="test endpoint finding",
        matched_indicator_id=indicator_id,
    )


def _seed_cloud_finding(conn, indicator_id: int, timestamp: str, severity: str = "high", confidence: int = 80) -> int:
    event_id = repo.insert_cloud_event(
        conn, provider="aws", event_name="AssumeRole", timestamp=timestamp
    )
    return repo.insert_cloud_finding(
        conn,
        event_id=event_id,
        finding_type="ioc_match",
        severity=severity,
        confidence=confidence,
        summary="test cloud finding",
        matched_indicator_id=indicator_id,
    )


def test_run_correlation_scenarios(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        # Scenario A: same indicator, endpoint + cloud finding, 10 minutes apart (within 60m window)
        indicator_a = _seed_indicator(conn, "203.0.113.11")
        _seed_endpoint_finding(conn, indicator_a, "2026-07-17T00:00:00Z")
        _seed_cloud_finding(conn, indicator_a, "2026-07-17T00:10:00Z")

        # Scenario B: same indicator, endpoint + cloud finding, 3 hours apart (outside window)
        indicator_b = _seed_indicator(conn, "203.0.113.22")
        _seed_endpoint_finding(conn, indicator_b, "2026-07-17T00:00:00Z")
        _seed_cloud_finding(conn, indicator_b, "2026-07-17T03:00:00Z")

        # Scenario C: indicator matched on endpoint side only, no cloud finding
        indicator_c = _seed_indicator(conn, "203.0.113.33")
        _seed_endpoint_finding(conn, indicator_c, "2026-07-17T00:00:00Z")
    finally:
        conn.close()

    run_correlation(db_path, window_minutes=60)

    conn = get_connection(db_path)
    try:
        rows_by_indicator = {}
        for indicator_id in (indicator_a, indicator_b, indicator_c):
            rows_by_indicator[indicator_id] = conn.execute(
                "SELECT * FROM correlations WHERE indicator_id = ?", (indicator_id,)
            ).fetchall()
    finally:
        conn.close()

    row_a = rows_by_indicator[indicator_a][0]
    assert len(rows_by_indicator[indicator_a]) == 1
    assert row_a["match_basis"] == "both"
    assert row_a["endpoint_finding_id"] is not None
    assert row_a["cloud_finding_id"] is not None

    row_b = rows_by_indicator[indicator_b][0]
    assert len(rows_by_indicator[indicator_b]) == 1
    assert row_b["match_basis"] == "ioc_value"
    assert row_b["endpoint_finding_id"] is not None
    assert row_b["cloud_finding_id"] is not None

    row_c = rows_by_indicator[indicator_c][0]
    assert len(rows_by_indicator[indicator_c]) == 1
    assert row_c["match_basis"] == "ioc_value"
    assert row_c["endpoint_finding_id"] is not None
    assert row_c["cloud_finding_id"] is None

    # in-window cross-source beats out-of-window cross-source beats one-sided
    assert row_a["score"] > row_b["score"] > row_c["score"]


def test_list_correlations_orders_by_score_desc_and_filters_min_score(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        indicator_a = _seed_indicator(conn, "203.0.113.44")
        _seed_endpoint_finding(conn, indicator_a, "2026-07-17T00:00:00Z")
        _seed_cloud_finding(conn, indicator_a, "2026-07-17T00:05:00Z")

        indicator_b = _seed_indicator(conn, "203.0.113.55")
        _seed_endpoint_finding(conn, indicator_b, "2026-07-17T00:00:00Z")
    finally:
        conn.close()

    run_correlation(db_path, window_minutes=60)

    conn = get_connection(db_path)
    try:
        all_rows = repo.list_correlations(conn)
        high_only = repo.list_correlations(conn, min_score=0.7)
    finally:
        conn.close()

    assert len(all_rows) == 2
    assert all_rows[0]["score"] >= all_rows[1]["score"]
    assert len(high_only) == 1
    assert high_only[0]["indicator_id"] == indicator_a
