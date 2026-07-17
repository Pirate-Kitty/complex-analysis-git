"""STIX 2.1 bundle ingestion. Local bundle files only -- no TAXII/network fetch here.

Only simple single-comparison STIX patterns are supported, e.g.:
    [ipv4-addr:value = '198.51.100.1']
    [file:hashes.'SHA-256' = '...']
Compound patterns (AND/OR, multiple comparisons) are logged and skipped rather than
partially/incorrectly parsed -- this is a documented limitation, not a bug.
"""

import json
import logging
import re
from pathlib import Path

import stix2

from cti.models.indicator import Indicator
from cti.utils.ioc import normalize_value

logger = logging.getLogger(__name__)

_SIMPLE_PATTERN_RE = re.compile(r"^\[\s*([\w.:'\"-]+)\s*=\s*'([^']*)'\s*\]$")

_PATH_TO_IOC_TYPE = {
    "ipv4-addr:value": "ip",
    "ipv6-addr:value": "ip",
    "domain-name:value": "domain",
    "url:value": "url",
    "email-addr:value": "email",
    "file:hashes.md5": "hash_md5",
    "file:hashes.'md5'": "hash_md5",
    "file:hashes.sha-1": "hash_sha1",
    "file:hashes.'sha-1'": "hash_sha1",
    "file:hashes.sha-256": "hash_sha256",
    "file:hashes.'sha-256'": "hash_sha256",
}


def _extract_from_pattern(pattern: str) -> tuple[str, str] | None:
    """Return (ioc_type, value) for a simple single-comparison pattern, else None."""
    match = _SIMPLE_PATTERN_RE.match(pattern.strip())
    if not match:
        return None

    path, value = match.group(1), match.group(2)
    ioc_type = _PATH_TO_IOC_TYPE.get(path.lower())
    if ioc_type is None:
        return None
    return ioc_type, value


def parse_stix_file(file_path: str | Path) -> list[Indicator]:
    """Parse a local STIX 2.1 bundle file and extract simple indicator patterns."""
    with open(file_path, encoding="utf-8") as f:
        raw = json.load(f)

    bundle = stix2.parse(raw, allow_custom=True)
    objects = getattr(bundle, "objects", None) or []

    indicators: list[Indicator] = []
    for obj in objects:
        if getattr(obj, "type", None) != "indicator":
            continue

        pattern = getattr(obj, "pattern", None)
        if not pattern:
            logger.warning("Skipping STIX indicator %s: no pattern", getattr(obj, "id", "?"))
            continue

        extracted = _extract_from_pattern(pattern)
        if extracted is None:
            logger.warning(
                "Skipping STIX indicator %s: unsupported/compound pattern: %s",
                getattr(obj, "id", "?"),
                pattern,
            )
            continue

        ioc_type, value = extracted
        indicators.append(
            Indicator(
                ioc_type=ioc_type,
                ioc_value=value,
                normalized_value=normalize_value(value),
                first_seen=str(getattr(obj, "valid_from", "")) or None,
                description=getattr(obj, "description", None) or getattr(obj, "name", None),
                confidence=int(getattr(obj, "confidence", 50)),
            )
        )

    return indicators
