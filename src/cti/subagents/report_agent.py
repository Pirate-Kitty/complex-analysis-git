"""Public report ingestion: fetch a URL, extract IOCs/TTPs, map ATT&CK techniques,
propose a simulation plan, and write a Markdown report.

Pipeline: SSRF-guarded fetch -> HTML-to-text -> single LLM extraction call
(schema-validated) -> defense-in-depth filter dropping any ATT&CK technique_id
not present in the vendored taxonomy -> persist source + extracted IOCs ->
write Markdown report. LLM/validation failures are caught and logged, never
abort the run -- the source row and (LLM-free) report stub still get written.
"""

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cti.db import repository as repo
from cti.db.connection import get_connection, init_db
from cti.ingestion.web import extract_text_from_html
from cti.llm.base import LLMBackend, LLMOutputValidationError
from cti.llm.schemas import ReportAnalysisLLMOutput
from cti.reporting.markdown import write_markdown_report
from cti.subagents.attack_taxonomy import load_technique_taxonomy
from cti.utils.ioc import infer_ioc_type, normalize_value
from cti.utils.net import fetch_url_safely

logger = logging.getLogger(__name__)

_PROMPT_PATH = Path(__file__).parent / "prompts" / "report_prompt.md"


def _render_prompt(taxonomy: dict[str, dict[str, str | None]]) -> str:
    lines = [
        f"{technique_id}: {info['name']} ({info['tactic']})"
        for technique_id, info in sorted(taxonomy.items())
    ]
    template = _PROMPT_PATH.read_text()
    return template.replace("{{TAXONOMY}}", "\n".join(lines))


def _filter_known_techniques(items: list, taxonomy: dict, url: str) -> list:
    """Drop any item whose technique_id isn't actually in the vendored taxonomy.

    Defense in depth: even though the prompt instructs the model to pick only
    from the enumerated list, don't trust that alone -- enforce it in code.
    """
    kept = []
    for item in items:
        if item.technique_id in taxonomy:
            kept.append(item)
        else:
            logger.warning(
                "Dropping %s referencing unknown technique_id %s for report %s",
                type(item).__name__,
                item.technique_id,
                url,
            )
    return kept


def analyze_report_url(
    url: str, db_path: str, backend: LLMBackend | None, out_dir: str
) -> dict[str, Any]:
    init_db(db_path)
    html = fetch_url_safely(url)
    text = extract_text_from_html(html)
    taxonomy = load_technique_taxonomy()

    conn = get_connection(db_path)
    try:
        source_id = repo.insert_source(
            conn,
            source_type="ti_url",
            origin=url,
            ingested_at=datetime.now(timezone.utc).isoformat(),
        )

        output: ReportAnalysisLLMOutput | None = None
        if backend is not None:
            try:
                response = backend.complete(
                    system=_render_prompt(taxonomy),
                    user=text,
                    response_schema=ReportAnalysisLLMOutput,
                    max_tokens=4096,
                )
                output = response.parsed
            except LLMOutputValidationError as exc:
                logger.warning("Report analysis LLM call failed validation for %s: %s", url, exc)

        ioc_count = 0
        if output is not None:
            output.attack_mappings = _filter_known_techniques(
                output.attack_mappings, taxonomy, url
            )
            output.simulation_plan = _filter_known_techniques(
                output.simulation_plan, taxonomy, url
            )

            for ioc in output.iocs:
                repo.upsert_indicator(
                    conn,
                    source_id=source_id,
                    ioc_type=ioc.ioc_type or infer_ioc_type(ioc.ioc_value),
                    ioc_value=ioc.ioc_value,
                    normalized_value=normalize_value(ioc.ioc_value),
                    description=ioc.context,
                )
                ioc_count += 1
    finally:
        conn.close()

    report_path = write_markdown_report(url, output, out_dir)

    return {"iocs": ioc_count, "report_path": str(report_path)}
