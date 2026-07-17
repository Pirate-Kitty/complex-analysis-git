"""Redaction helper for logging telemetry that may carry sensitive fields."""

_SENSITIVE_KEYS = {"host", "user", "actor", "source_ip", "dest_ip", "email"}


def redact_dict(data: dict) -> dict:
    """Return a copy of data with sensitive keys masked, safe to log at INFO/WARNING.

    Raw/unredacted payloads should only ever be logged at DEBUG.
    """
    return {
        key: ("***REDACTED***" if key.lower() in _SENSITIVE_KEYS else value)
        for key, value in data.items()
    }
