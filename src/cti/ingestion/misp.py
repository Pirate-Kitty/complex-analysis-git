"""MISP JSON export ingestion. Parses a static Event->Attribute export file.

Live MISP-API pulls (via pymisp) are an optional extra (`cti[misp]`), not part of
this core, fully-offline file-based path.
"""

import json
import logging
from pathlib import Path

from cti.models.indicator import Indicator
from cti.utils.ioc import infer_ioc_type, normalize_value

logger = logging.getLogger(__name__)

_MISP_TYPE_TO_IOC_TYPE = {
    "ip-src": "ip",
    "ip-dst": "ip",
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
    "uri": "url",
    "md5": "hash_md5",
    "sha1": "hash_sha1",
    "sha256": "hash_sha256",
    "email-src": "email",
    "email-dst": "email",
    "email": "email",
}


def _build_indicator(attribute: dict) -> Indicator | None:
    value = attribute.get("value")
    if not value or not isinstance(value, str):
        return None

    misp_type = attribute.get("type", "")
    ioc_type = _MISP_TYPE_TO_IOC_TYPE.get(misp_type, infer_ioc_type(value))

    tags = [tag.get("name") for tag in attribute.get("Tag", []) if tag.get("name")]

    return Indicator(
        ioc_type=ioc_type,
        ioc_value=value,
        normalized_value=normalize_value(value),
        first_seen=attribute.get("first_seen"),
        last_seen=attribute.get("last_seen"),
        confidence=50,
        tlp=None,
        tags=tags,
        description=attribute.get("comment") or None,
    )


def parse_misp_file(file_path: str | Path) -> list[Indicator]:
    """Parse a static MISP JSON Event export and extract its Attributes as indicators."""
    with open(file_path, encoding="utf-8") as f:
        data = json.load(f)

    event = data.get("Event", data)
    attributes = event.get("Attribute", [])

    indicators: list[Indicator] = []
    for i, attribute in enumerate(attributes):
        if not isinstance(attribute, dict):
            logger.warning("Skipping attribute %d in %s: not an object", i, file_path)
            continue
        try:
            indicator = _build_indicator(attribute)
        except (ValueError, TypeError) as exc:
            logger.warning("Skipping attribute %d in %s: %s", i, file_path, exc)
            continue
        if indicator is None:
            logger.warning("Skipping attribute %d in %s: missing value", i, file_path)
            continue
        indicators.append(indicator)

    return indicators
