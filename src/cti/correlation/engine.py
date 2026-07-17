"""Cross-source correlation: pivots on shared matched_indicator_id across endpoint and
cloud findings. Same indicator hit on both sides within window_minutes -> match_basis
"both"; outside the window -> "ioc_value" only. One-sided hits are still persisted (for
audit completeness) at a penalized score so they rank last, not treated as cross-source.
"""

from collections import defaultdict
from datetime import datetime, timezone

from cti.correlation.scoring import compute_score, max_severity
from cti.db import repository as repo
from cti.db.connection import get_connection, init_db

_ONE_SIDED_PENALTY = 0.5


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _within_window(ts_a: str | None, ts_b: str | None, window_minutes: int) -> bool:
    dt_a, dt_b = _parse_timestamp(ts_a), _parse_timestamp(ts_b)
    if dt_a is None or dt_b is None:
        return False
    delta_minutes = abs((dt_a - dt_b).total_seconds()) / 60
    return delta_minutes <= window_minutes


def run_correlation(db_path: str, window_minutes: int = 60) -> list[int]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        by_indicator: dict[int, dict[str, list]] = defaultdict(lambda: {"endpoint": [], "cloud": []})
        for row in repo.list_endpoint_findings_with_timestamps(conn):
            by_indicator[row["matched_indicator_id"]]["endpoint"].append(row)
        for row in repo.list_cloud_findings_with_timestamps(conn):
            by_indicator[row["matched_indicator_id"]]["cloud"].append(row)

        created_ids: list[int] = []
        now = datetime.now(timezone.utc).isoformat()

        for indicator_id, groups in by_indicator.items():
            indicator = repo.get_indicator_by_id(conn, indicator_id)
            indicator_confidence = indicator["confidence"] if indicator else 50
            ioc_value = indicator["ioc_value"] if indicator else str(indicator_id)

            endpoint_findings = groups["endpoint"]
            cloud_findings = groups["cloud"]

            if endpoint_findings and cloud_findings:
                for ef in endpoint_findings:
                    for cf in cloud_findings:
                        within_window = _within_window(
                            ef["event_timestamp"], cf["event_timestamp"], window_minutes
                        )
                        match_basis = "both" if within_window else "ioc_value"
                        score = compute_score(
                            indicator_confidence=indicator_confidence,
                            endpoint_severity=ef["severity"],
                            cloud_severity=cf["severity"],
                            within_window=within_window,
                            endpoint_confidence=ef["confidence"],
                            cloud_confidence=cf["confidence"],
                        )
                        correlation_id = repo.insert_correlation(
                            conn,
                            indicator_id=indicator_id,
                            endpoint_finding_id=ef["id"],
                            cloud_finding_id=cf["id"],
                            match_basis=match_basis,
                            score=score,
                            severity=max_severity(ef["severity"], cf["severity"]),
                            summary=(
                                f"Indicator {ioc_value} matched in both endpoint and "
                                f"cloud findings ({match_basis})"
                            ),
                            created_at=now,
                        )
                        created_ids.append(correlation_id)
                continue

            for ef in endpoint_findings:
                score = (
                    compute_score(
                        indicator_confidence=indicator_confidence,
                        endpoint_severity=ef["severity"],
                        cloud_severity=None,
                        within_window=False,
                        endpoint_confidence=ef["confidence"],
                        cloud_confidence=None,
                    )
                    * _ONE_SIDED_PENALTY
                )
                correlation_id = repo.insert_correlation(
                    conn,
                    indicator_id=indicator_id,
                    endpoint_finding_id=ef["id"],
                    cloud_finding_id=None,
                    match_basis="ioc_value",
                    score=score,
                    severity=ef["severity"],
                    summary=f"Endpoint-only indicator match: {ioc_value}",
                    created_at=now,
                )
                created_ids.append(correlation_id)

            for cf in cloud_findings:
                score = (
                    compute_score(
                        indicator_confidence=indicator_confidence,
                        endpoint_severity=None,
                        cloud_severity=cf["severity"],
                        within_window=False,
                        endpoint_confidence=None,
                        cloud_confidence=cf["confidence"],
                    )
                    * _ONE_SIDED_PENALTY
                )
                correlation_id = repo.insert_correlation(
                    conn,
                    indicator_id=indicator_id,
                    endpoint_finding_id=None,
                    cloud_finding_id=cf["id"],
                    match_basis="ioc_value",
                    score=score,
                    severity=cf["severity"],
                    summary=f"Cloud-only indicator match: {ioc_value}",
                    created_at=now,
                )
                created_ids.append(correlation_id)
    finally:
        conn.close()

    return created_ids
