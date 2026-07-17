from pathlib import Path

from typer.testing import CliRunner

from cti.cli.main import app
from cti.db.connection import get_connection

DATA_DIR = Path(__file__).parent.parent / "data"

runner = CliRunner()


def test_full_pipeline_ingest_analyze_correlate(tmp_path: Path, fake_llm_backend) -> None:
    db_path = tmp_path / "test.db"

    result = runner.invoke(app, ["init-db", "--db", str(db_path)])
    assert result.exit_code == 0, result.output

    # IOC shared by sysmon_sample.json (dest_ip) and cloudtrail_sample.json (source_ip)
    shared_ioc_file = tmp_path / "shared_ioc.json"
    shared_ioc_file.write_text(
        '[{"value": "198.51.100.44", "type": "ip", "confidence": 85, '
        '"description": "Synthetic shared test IOC"}]'
    )

    result = runner.invoke(
        app,
        ["ingest-ti", str(shared_ioc_file), "--format", "json", "--db", str(db_path)],
    )
    assert result.exit_code == 0, result.output
    assert "Ingested 1 indicator(s)" in result.output

    result = runner.invoke(
        app,
        ["analyze-endpoint", str(DATA_DIR / "sysmon_sample.json"), "--db", str(db_path)],
    )
    assert result.exit_code == 0, result.output

    result = runner.invoke(
        app,
        ["analyze-cloud", str(DATA_DIR / "cloudtrail_sample.json"), "--db", str(db_path)],
    )
    assert result.exit_code == 0, result.output

    result = runner.invoke(app, ["correlate", "--db", str(db_path), "--output", "json"])
    assert result.exit_code == 0, result.output

    # both subagents' one "interesting" (unmatched) event should have triggered a fake LLM call
    assert len(fake_llm_backend.calls) == 2

    conn = get_connection(db_path)
    try:
        cross_source_rows = conn.execute(
            "SELECT * FROM correlations WHERE match_basis = 'both'"
        ).fetchall()
    finally:
        conn.close()

    assert len(cross_source_rows) == 1
    assert cross_source_rows[0]["score"] > 0.7
