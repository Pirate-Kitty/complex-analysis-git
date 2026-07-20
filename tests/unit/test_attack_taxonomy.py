import re

from cti.subagents.attack_taxonomy import load_technique_taxonomy

_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def test_load_technique_taxonomy_returns_valid_entries() -> None:
    taxonomy = load_technique_taxonomy()

    assert len(taxonomy) > 0
    for technique_id, info in taxonomy.items():
        assert _TECHNIQUE_ID_RE.match(technique_id)
        assert info["name"]
