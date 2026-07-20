"""Markdown report writer for `cti ingest-ti-url`.

Filenames are never derived from a raw substring of the (attacker-influenced)
source URL -- only a content hash, a regex-sanitized hostname slug, and our
own timestamp format ever reach the filesystem path. This closes off path
traversal, absolute-path injection, and null-byte tricks via a malicious URL.
"""

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

import httpx

from cti.llm.schemas import ReportAnalysisLLMOutput

_TAXONOMY_DISCLAIMER = (
    "ATT&CK mappings are drawn from a curated seed taxonomy vendored in this "
    "tool (`src/cti/data/attack_techniques.json`), not a live MITRE ATT&CK "
    "export. Verify technique IDs against the current MITRE ATT&CK dataset "
    "before acting on them."
)


def _safe_filename_stem(url: str) -> str:
    """Derive a filesystem-safe stem from a URL. Never uses the URL string
    directly in a path -- a short hash plus a sanitized, truncated hostname.
    """
    host = httpx.URL(url).host or "unknown-host"
    host_slug = re.sub(r"[^a-z0-9.-]", "_", host.lower())[:50]
    url_hash = hashlib.sha256(url.encode()).hexdigest()[:10]
    return f"{host_slug}-{url_hash}"


def write_markdown_report(
    url: str, output: ReportAnalysisLLMOutput | None, out_dir: str
) -> Path:
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"{timestamp}-{_safe_filename_stem(url)}.md"
    report_path = out_path / filename

    resolved_out = out_path.resolve()
    resolved_report = report_path.resolve()
    if resolved_out not in resolved_report.parents:
        raise ValueError("Resolved report path escaped the output directory")

    report_path.write_text(_render_markdown(url, output), encoding="utf-8")
    return report_path


def _render_markdown(url: str, output: ReportAnalysisLLMOutput | None) -> str:
    generated_at = datetime.now(timezone.utc).isoformat()
    lines = [
        "# Threat Report Analysis",
        "",
        f"**Source URL:** {url}",
        f"**Generated:** {generated_at}",
        "",
    ]

    if output is None:
        lines += [
            "No LLM backend was available for this run, so TTP/IOC extraction, "
            "ATT&CK mapping, and simulation-plan generation were skipped. The "
            "source URL has still been recorded.",
        ]
        return "\n".join(lines) + "\n"

    lines += ["## Summary", "", output.summary, ""]

    lines += ["## Extracted IOCs", ""]
    if output.iocs:
        lines += ["| Type | Value | Context |", "| --- | --- | --- |"]
        for ioc in output.iocs:
            context = (ioc.context or "").replace("|", "\\|").replace("\n", " ")
            value = ioc.ioc_value.replace("|", "\\|")
            lines.append(f"| {ioc.ioc_type} | {value} | {context} |")
    else:
        lines.append("_No indicators of compromise were extracted from this report._")
    lines.append("")

    lines += ["## ATT&CK Mappings", "", f"> {_TAXONOMY_DISCLAIMER}", ""]
    if output.attack_mappings:
        lines += [
            "| Technique | Name | Tactic | Confidence | Rationale |",
            "| --- | --- | --- | --- | --- |",
        ]
        for mapping in output.attack_mappings:
            rationale = mapping.rationale.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {mapping.technique_id} | {mapping.technique_name} | "
                f"{mapping.tactic or ''} | {mapping.confidence} | {rationale} |"
            )
    else:
        lines.append("_No ATT&CK techniques were mapped for this report._")
    lines.append("")

    lines += ["## Simulation / Detection Plan", ""]
    if output.simulation_plan:
        by_technique: dict[str, list] = {}
        for step in output.simulation_plan:
            by_technique.setdefault(step.technique_id, []).append(step)
        for technique_id in sorted(by_technique):
            lines.append(f"### {technique_id}")
            lines.append("")
            for step in by_technique[technique_id]:
                lines.append(f"- **Simulation:** {step.description}")
                lines.append(f"  **Detection idea:** {step.detection_idea}")
            lines.append("")
    else:
        lines.append("_No simulation/detection steps were proposed for this report._")
        lines.append("")

    return "\n".join(lines) + "\n"
