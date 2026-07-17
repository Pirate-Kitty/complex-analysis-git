import logging

import typer

from cti.llm.factory import get_backend
from cti.subagents.cloud_agent import analyze_cloud_file
from cti.subagents.endpoint_agent import analyze_endpoint_file

logger = logging.getLogger(__name__)

app = typer.Typer(help="Endpoint/cloud telemetry analysis commands.")


def _resolve_backend(backend_name: str):
    try:
        return get_backend(backend_name)
    except RuntimeError as exc:
        logger.warning("LLM backend unavailable, continuing deterministic-only: %s", exc)
        return None


@app.command("analyze-endpoint")
def analyze_endpoint(
    file: str = typer.Argument(..., help="Path to the endpoint telemetry file to analyze."),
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
) -> None:
    """Analyze endpoint (EDR/Sysmon-style) telemetry for IOC matches and anomalies."""
    llm_backend = _resolve_backend(backend)

    result = analyze_endpoint_file(file, db, backend=llm_backend)

    typer.echo(
        f"Analyzed {result['events']} event(s) from {file}: "
        f"{result['deterministic_findings']} IOC match(es), "
        f"{result['llm_findings']} LLM-assisted finding(s)"
    )


@app.command("analyze-cloud")
def analyze_cloud(
    file: str = typer.Argument(..., help="Path to the cloud audit log file to analyze."),
    provider: str = typer.Option("aws", "--provider", help="Cloud provider (aws|azure|gcp)."),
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
) -> None:
    """Analyze cloud audit logs (CloudTrail/Azure/GCP-style) for IOC matches and anomalies."""
    llm_backend = _resolve_backend(backend)

    result = analyze_cloud_file(file, db, provider=provider, backend=llm_backend)

    typer.echo(
        f"Analyzed {result['events']} event(s) from {file}: "
        f"{result['deterministic_findings']} IOC match(es), "
        f"{result['llm_findings']} LLM-assisted finding(s)"
    )
