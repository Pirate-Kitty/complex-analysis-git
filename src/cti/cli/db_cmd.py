import typer

from cti.db.connection import init_db

app = typer.Typer(help="Database management commands.")


@app.command("init-db")
def init_db_command(
    db: str = typer.Option("./cti.db", "--db", help="Path to the SQLite database file."),
) -> None:
    """Create the SQLite database file and tables if they don't already exist."""
    init_db(db)
    typer.echo(f"Initialized database at {db}")
