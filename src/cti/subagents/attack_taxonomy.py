"""Loader for the vendored ATT&CK technique taxonomy.

See `src/cti/data/attack_techniques.json` for provenance and caveats -- it is
a manually curated seed list, not a live/version-pinned MITRE ATT&CK export.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_DATA_PATH = Path(__file__).parent.parent / "data" / "attack_techniques.json"


@lru_cache(maxsize=1)
def load_technique_taxonomy() -> dict[str, dict[str, str | None]]:
    """Returns {technique_id: {"name": ..., "tactic": ...}}, loaded once from
    the vendored JSON at `src/cti/data/attack_techniques.json`.
    """
    raw = json.loads(_DATA_PATH.read_text(encoding="utf-8"))
    return {
        entry["technique_id"]: {"name": entry["name"], "tactic": entry.get("tactic")}
        for entry in raw["techniques"]
    }
