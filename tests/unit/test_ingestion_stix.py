from pathlib import Path

from typer.testing import CliRunner

from cti.cli.main import app
from cti.db.connection import get_connection
from cti.ingestion.stix import parse_stix_file

DATA_DIR = Path(__file__).parent.parent / "data"

runner = CliRunner()


def test_parse_stix_file_extracts_simple_patterns_and_skips_compound() -> None:
    indicators = parse_stix_file(DATA_DIR / "stix_bundle_sample.json")

    # 4 indicator SDOs in the fixture, 1 has a compound pattern -> 3 valid indicators
    assert len(indicators) == 3

    by_value = {i.ioc_value: i for i in indicators}
    assert by_value["198.51.100.77"].ioc_type == "ip"
    assert by_value["malicious.example"].ioc_type == "domain"
    assert (
        by_value["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"].ioc_type
        == "hash_sha256"
    )
    # the compound-pattern indicator's IOCs must not leak through
    assert "203.0.113.99" not in by_value
    assert "other.example" not in by_value


def test_ingest_ti_stix_cli_round_trip(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"

    result = runner.invoke(
        app,
        [
            "ingest-ti",
            str(DATA_DIR / "stix_bundle_sample.json"),
            "--format",
            "stix",
            "--db",
            str(db_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Ingested 3 indicator(s)" in result.output

    conn = get_connection(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) AS n FROM indicators").fetchone()["n"]
    finally:
        conn.close()
    assert count == 3
