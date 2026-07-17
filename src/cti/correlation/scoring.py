"""Heuristic 0-1 correlation scoring. Deterministic given the same DB contents.

score = 0.3 * (indicator.confidence / 100)
      + 0.3 * severity_weight(max(endpoint_sev, cloud_sev))
      + 0.2 * (1.0 if within_window else 0.3)
      + 0.2 * (avg(endpoint_finding.confidence, cloud_finding.confidence) / 100)
"""

_SEVERITY_ORDER = ("low", "medium", "high", "critical")
_SEVERITY_WEIGHT = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}


def severity_weight(severity: str) -> float:
    return _SEVERITY_WEIGHT.get(severity.lower(), 0.25)


def max_severity(a: str | None, b: str | None) -> str:
    candidates = [s for s in (a, b) if s]
    if not candidates:
        return "low"
    return max(candidates, key=lambda s: _SEVERITY_ORDER.index(s.lower()))


def compute_score(
    *,
    indicator_confidence: int,
    endpoint_severity: str | None,
    cloud_severity: str | None,
    within_window: bool,
    endpoint_confidence: int | None,
    cloud_confidence: int | None,
) -> float:
    severities = [s for s in (endpoint_severity, cloud_severity) if s]
    max_sev_weight = max((severity_weight(s) for s in severities), default=0.0)

    confidences = [c for c in (endpoint_confidence, cloud_confidence) if c is not None]
    avg_confidence = sum(confidences) / len(confidences) if confidences else 0.0

    score = (
        0.3 * (indicator_confidence / 100)
        + 0.3 * max_sev_weight
        + 0.2 * (1.0 if within_window else 0.3)
        + 0.2 * (avg_confidence / 100)
    )
    return round(score, 4)
