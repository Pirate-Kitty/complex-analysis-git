import json

import typer
from rich.console import Console
from rich.table import Table

from cti.correlation.engine import run_correlation
from cti.db import repository as repo
from cti.db.connection import get_connection

app = typer.Typer(help="Cross-source correlation commands.")

console = Console()


@app.command("correlate")
def correlate(
    db: str = typer.Option("./cti.db", "--db", help="Path to the SQLite database file."),
    window_minutes: int = typer.Option(
        60,
        "--window-minutes",
        help="Time window (minutes) for cross-source time-proximity matching.",
    ),
    min_score: float = typer.Option(
        0.0, "--min-score", help="Minimum correlation score to display."
    ),
    output: str = typer.Option("table", "--output", help="Output format: table|json"),
) -> None:
    """Correlate TI indicators across endpoint and cloud findings and rank results."""
    run_correlation(db, window_minutes=window_minutes)

    conn = get_connection(db)
    try:
        rows = repo.list_correlations(conn, min_score=min_score)
    finally:
        conn.close()

    if output == "json":
        typer.echo(json.dumps([dict(row) for row in rows], indent=2))
        return

    if not rows:
        typer.echo("No correlations found.")
        return

    table = Table(title="Correlated Findings")
    table.add_column("Score", justify="right")
    table.add_column("Severity")
    table.add_column("Basis")
    table.add_column("Indicator ID", justify="right")
    table.add_column("Endpoint Finding", justify="right")
    table.add_column("Cloud Finding", justify="right")
    table.add_column("Summary")

    for row in rows:
        table.add_row(
            f"{row['score']:.2f}",
            row["severity"] or "",
            row["match_basis"] or "",
            str(row["indicator_id"]),
            str(row["endpoint_finding_id"] or "-"),
            str(row["cloud_finding_id"] or "-"),
            row["summary"] or "",
        )

    console.print(table)
