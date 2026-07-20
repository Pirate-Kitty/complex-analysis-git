import typer

from cti import __version__
from cti.cli import analyze, backends_cmd, correlate_cmd, db_cmd, ingest, report_ingest

app = typer.Typer(help="cti: threat intel ingestion and cross-source analysis CLI")
app.add_typer(db_cmd.app)
app.add_typer(ingest.app)
app.add_typer(report_ingest.app)
app.add_typer(analyze.app)
app.add_typer(correlate_cmd.app)
app.add_typer(backends_cmd.app)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show the cti version and exit.",
    ),
) -> None:
    """cti: threat intel ingestion and cross-source analysis CLI."""


if __name__ == "__main__":
    app()
