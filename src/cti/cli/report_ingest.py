import logging

import httpx
import typer

from cti.llm.factory import get_backend
from cti.subagents.report_agent import analyze_report_url
from cti.utils.net import UnsafeURLError

logger = logging.getLogger(__name__)

app = typer.Typer(help="Public threat report ingestion and analysis commands.")


def _resolve_backend(backend_name: str):
    try:
        return get_backend(backend_name)
    except RuntimeError as exc:
        logger.warning("LLM backend unavailable, continuing without report analysis: %s", exc)
        return None


@app.command("ingest-ti-url")
def ingest_ti_url(
    url: str = typer.Argument(..., help="Public report URL to fetch and analyze."),
    backend: str = typer.Option(
        "claude",
        "--backend",
        help=(
            "LLM backend to use (claude|litellm|ollama). Defaults to claude. "
            "litellm/ollama are only ever used when explicitly passed here -- never "
            "selected automatically, silently, or as a fallback."
        ),
    ),
    db: str = typer.Option("./cti.db", "--db", help="Path to the SQLite database file."),
    out_dir: str = typer.Option(
        "./analysis", "--out-dir", help="Directory to write the Markdown report into."
    ),
) -> None:
    """Fetch a public report URL, extract IOCs/TTPs, map ATT&CK techniques, propose a
    simulation plan, and write a Markdown report.
    """
    llm_backend = _resolve_backend(backend)

    try:
        result = analyze_report_url(url, db, backend=llm_backend, out_dir=out_dir)
    except UnsafeURLError as exc:
        typer.echo(f"Refusing to fetch {url}: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except httpx.HTTPError as exc:
        typer.echo(f"Failed to fetch {url}: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(
        f"Analyzed report {url}: {result['iocs']} IOC(s) extracted, "
        f"report written to {result['report_path']}"
    )
