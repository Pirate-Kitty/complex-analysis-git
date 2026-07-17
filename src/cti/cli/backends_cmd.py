import time

import typer
from rich.console import Console
from rich.table import Table

from cti.llm.factory import get_backend
from cti.llm.schemas import FindingLLMOutput

app = typer.Typer(help="LLM backend verification commands.")

console = Console()

_VERIFY_SYSTEM_PROMPT = (
    "You are verifying that this LLM backend is reachable and returns correctly "
    "structured output for the cti security analysis tool. This is a connectivity "
    "and output-format check, not a real security analysis."
)
_VERIFY_USER_PROMPT = (
    '{"event_type": "test", "description": "This is a synthetic connectivity check, '
    'not a real event. Respond with a low-severity, low-confidence assessment."}'
)


def _check_backend(name: str) -> dict:
    start = time.monotonic()
    try:
        backend = get_backend(name)
    except RuntimeError as exc:
        return {
            "backend": name,
            "model": None,
            "status": "skipped",
            "latency_ms": None,
            "detail": str(exc),
        }

    try:
        response = backend.complete(
            system=_VERIFY_SYSTEM_PROMPT,
            user=_VERIFY_USER_PROMPT,
            response_schema=FindingLLMOutput,
            max_tokens=256,
        )
    except Exception as exc:
        # Any backend failure (auth, network, malformed output) is reported in the
        # table rather than crashing the whole verification run.
        return {
            "backend": name,
            "model": backend.name,
            "status": "fail",
            "latency_ms": round((time.monotonic() - start) * 1000, 1),
            "detail": str(exc),
        }

    latency_ms = round((time.monotonic() - start) * 1000, 1)
    output: FindingLLMOutput | None = response.parsed

    if output is None or not output.summary.strip():
        return {
            "backend": name,
            "model": response.model,
            "status": "fail",
            "latency_ms": latency_ms,
            "detail": "empty or missing summary in response",
        }

    return {
        "backend": name,
        "model": response.model,
        "status": "ok",
        "latency_ms": latency_ms,
        "detail": output.summary,
    }


@app.command("verify-backends")
def verify_backends(
    backends: str = typer.Option(
        "claude",
        "--backends",
        help=(
            "Comma-separated list of backends to verify (claude,litellm,ollama). "
            "Defaults to claude only -- litellm/ollama are only ever checked when "
            "explicitly listed here, never automatically or via config."
        ),
    ),
) -> None:
    """Check that configured LLM backends are reachable and return valid structured output."""
    names = [n.strip() for n in backends.split(",") if n.strip()]
    results = [_check_backend(name) for name in names]

    table = Table(title="LLM Backend Verification")
    table.add_column("Backend")
    table.add_column("Model")
    table.add_column("Status")
    table.add_column("Latency (ms)", justify="right")
    table.add_column("Detail")

    for result in results:
        table.add_row(
            result["backend"],
            result["model"] or "-",
            result["status"],
            str(result["latency_ms"]) if result["latency_ms"] is not None else "-",
            (result["detail"] or "")[:80],
        )

    console.print(table)

    if any(result["status"] == "fail" for result in results):
        raise typer.Exit(code=1)
