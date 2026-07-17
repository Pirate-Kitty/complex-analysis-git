import json
from datetime import datetime, timezone
from enum import Enum

import typer

from cti.db import repository as repo
from cti.db.connection import get_connection, init_db
from cti.ingestion.json_csv import parse_csv_file, parse_json_file
from cti.ingestion.misp import parse_misp_file
from cti.ingestion.stix import parse_stix_file

app = typer.Typer(help="Threat intel ingestion commands.")


class IngestFormat(str, Enum):
    json = "json"
    csv = "csv"
    stix = "stix"
    misp = "misp"


_PARSERS = {
    IngestFormat.json: parse_json_file,
    IngestFormat.csv: parse_csv_file,
    IngestFormat.stix: parse_stix_file,
    IngestFormat.misp: parse_misp_file,
}


@app.command("ingest-ti")
def ingest_ti(
    file: str = typer.Argument(..., help="Path to the indicator file to ingest."),
    format: IngestFormat = typer.Option(..., "--format", help="Input file format."),
    db: str = typer.Option("./cti.db", "--db", help="Path to the SQLite database file."),
) -> None:
    """Ingest threat intel indicators from a JSON or CSV file into the local database."""
    init_db(db)
    indicators = _PARSERS[format](file)

    conn = get_connection(db)
    try:
        source_id = repo.insert_source(
            conn,
            source_type=format.value,
            origin=file,
            ingested_at=datetime.now(timezone.utc).isoformat(),
        )
        for indicator in indicators:
            repo.upsert_indicator(
                conn,
                source_id=source_id,
                ioc_type=indicator.ioc_type,
                ioc_value=indicator.ioc_value,
                normalized_value=indicator.normalized_value,
                first_seen=indicator.first_seen,
                last_seen=indicator.last_seen,
                confidence=indicator.confidence,
                tlp=indicator.tlp,
                tags_json=json.dumps(indicator.tags) if indicator.tags else None,
                description=indicator.description,
            )
    finally:
        conn.close()

    typer.echo(f"Ingested {len(indicators)} indicator(s) from {file} into {db}")
