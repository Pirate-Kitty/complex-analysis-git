"""Generic JSON/CSV indicator ingestion. Untrusted input: stdlib json/csv only, no eval/pickle."""

import csv
import json
import logging
from pathlib import Path

from cti.models.indicator import Indicator
from cti.utils.ioc import infer_ioc_type, normalize_value

logger = logging.getLogger(__name__)


def _build_indicator(raw: dict) -> Indicator | None:
    value = raw.get("value") or raw.get("ioc_value")
    if not value or not isinstance(value, str):
        return None

    ioc_type = raw.get("type") or raw.get("ioc_type") or infer_ioc_type(value)
    tags = raw.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(";") if t.strip()]

    return Indicator(
        ioc_type=ioc_type,
        ioc_value=value,
        normalized_value=normalize_value(value),
        first_seen=raw.get("first_seen"),
        last_seen=raw.get("last_seen"),
        confidence=int(raw.get("confidence", 50)),
        tlp=raw.get("tlp"),
        tags=tags,
        description=raw.get("description"),
    )


def parse_json_file(file_path: str | Path) -> list[Indicator]:
    """Parse a JSON file containing a top-level array of indicator objects."""
    with open(file_path, encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise ValueError(f"{file_path}: expected a top-level JSON array of indicator objects")

    indicators: list[Indicator] = []
    for i, raw in enumerate(data):
        if not isinstance(raw, dict):
            logger.warning("Skipping row %d in %s: not a JSON object", i, file_path)
            continue
        try:
            indicator = _build_indicator(raw)
        except (ValueError, TypeError) as exc:
            logger.warning("Skipping row %d in %s: %s", i, file_path, exc)
            continue
        if indicator is None:
            logger.warning("Skipping row %d in %s: missing indicator value", i, file_path)
            continue
        indicators.append(indicator)

    return indicators


def parse_csv_file(file_path: str | Path) -> list[Indicator]:
    """Parse a CSV file with a header row of indicator fields (value, type, confidence, ...)."""
    indicators: list[Indicator] = []
    with open(file_path, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for i, raw in enumerate(reader):
            try:
                indicator = _build_indicator(raw)
            except (ValueError, TypeError) as exc:
                logger.warning("Skipping row %d in %s: %s", i, file_path, exc)
                continue
            if indicator is None:
                logger.warning("Skipping row %d in %s: missing indicator value", i, file_path)
                continue
            indicators.append(indicator)

    return indicators
