from pathlib import Path

from typer.testing import CliRunner

from cti.cli.main import app
from cti.db.connection import get_connection
from cti.ingestion.misp import parse_misp_file

DATA_DIR = Path(__file__).parent.parent / "data"

runner = CliRunner()


def test_parse_misp_file_maps_types_and_skips_malformed_attributes() -> None:
    indicators = parse_misp_file(DATA_DIR / "misp_export_sample.json")

    # 4 attributes in the fixture, 1 is intentionally missing a value -> 3 valid indicators
    assert len(indicators) == 3

    by_value = {i.ioc_value: i for i in indicators}
    assert by_value["198.51.100.44"].ioc_type == "ip"
    assert by_value["198.51.100.44"].tags == ["malware", "c2"]
    assert by_value["bad-actor.example"].ioc_type == "domain"
    assert (
        by_value["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"].ioc_type
        == "hash_sha256"
    )


def test_ingest_ti_misp_cli_round_trip(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"

    result = runner.invoke(
        app,
        [
            "ingest-ti",
            str(DATA_DIR / "misp_export_sample.json"),
            "--format",
            "misp",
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
