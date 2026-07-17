from pathlib import Path

from typer.testing import CliRunner

from cti.cli.main import app
from cti.db.connection import get_connection
from cti.ingestion.json_csv import parse_csv_file, parse_json_file

DATA_DIR = Path(__file__).parent.parent / "data"

runner = CliRunner()


def test_parse_json_file_infers_types_and_skips_malformed_rows() -> None:
    indicators = parse_json_file(DATA_DIR / "indicators_sample.json")

    # 4 rows in the fixture, 1 is intentionally malformed -> 3 valid indicators
    assert len(indicators) == 3

    by_value = {i.ioc_value: i for i in indicators}
    assert by_value["198.51.100.23"].ioc_type == "ip"
    assert by_value["evil.example.com"].ioc_type == "domain"
    assert by_value["44d88612fea8a8f36de82e1278abb02f"].ioc_type == "hash_md5"
    assert by_value["198.51.100.23"].tags == ["malware", "c2"]


def test_parse_csv_file_infers_types_and_skips_malformed_rows() -> None:
    indicators = parse_csv_file(DATA_DIR / "indicators_sample.csv")

    # 3 rows in the fixture, 1 is intentionally missing a value -> 2 valid indicators
    assert len(indicators) == 2

    by_value = {i.ioc_value: i for i in indicators}
    assert by_value["203.0.113.5"].ioc_type == "ip"
    assert by_value["203.0.113.5"].tags == ["phishing", "test"]
    assert by_value["bad-domain.example"].ioc_type == "domain"


def test_ingest_ti_json_cli_round_trip(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"

    result = runner.invoke(
        app,
        [
            "ingest-ti",
            str(DATA_DIR / "indicators_sample.json"),
            "--format",
            "json",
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


def test_ingest_ti_csv_cli_round_trip(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"

    result = runner.invoke(
        app,
        [
            "ingest-ti",
            str(DATA_DIR / "indicators_sample.csv"),
            "--format",
            "csv",
            "--db",
            str(db_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Ingested 2 indicator(s)" in result.output

    conn = get_connection(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) AS n FROM indicators").fetchone()["n"]
    finally:
        conn.close()
    assert count == 2
