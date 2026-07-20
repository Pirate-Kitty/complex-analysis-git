from pathlib import Path

import httpx
import respx

from cti.db import repository as repo
from cti.db.connection import get_connection
from cti.llm.base import LLMResponse
from cti.llm.schemas import AttackMapping, ExtractedIOC, ReportAnalysisLLMOutput, SimulationStep
from cti.subagents.report_agent import analyze_report_url

DATA_DIR = Path(__file__).parent.parent / "data"
_REPORT_URL = "http://report.example/threat-writeup"
_PUBLIC_IP = "8.8.8.8"  # arbitrary non-private mock DNS answer; respx intercepts the actual call


class FakeReportLLMBackend:
    name = "fake"

    def __init__(self, output: ReportAnalysisLLMOutput) -> None:
        self._output = output
        self.calls: list[dict] = []

    def complete(self, *, system, user, response_schema=None, max_tokens=1024) -> LLMResponse:
        self.calls.append({"system": system, "user": user})
        return LLMResponse(
            text=self._output.model_dump_json(),
            parsed=self._output,
            raw={},
            backend=self.name,
            model="fake-model",
        )


def _mock_report_fetch(monkeypatch) -> None:
    monkeypatch.setattr(
        "cti.utils.net.socket.getaddrinfo",
        lambda host, port, *a, **k: [(2, 1, 6, "", (_PUBLIC_IP, 0))],
    )
    html = (DATA_DIR / "report_sample.html").read_text()
    respx.get(_REPORT_URL).mock(return_value=httpx.Response(200, text=html))


@respx.mock
def test_analyze_report_url_persists_iocs_and_filters_unknown_technique(
    tmp_path: Path, monkeypatch
) -> None:
    _mock_report_fetch(monkeypatch)

    fake_output = ReportAnalysisLLMOutput(
        summary="Synthetic phishing campaign delivering a PowerShell-based payload.",
        iocs=[
            ExtractedIOC(ioc_type="ip", ioc_value="203.0.113.50", context="C2 server"),
            ExtractedIOC(ioc_type="domain", ioc_value="c2.example", context="C2 domain"),
        ],
        attack_mappings=[
            AttackMapping(
                technique_id="T1566",
                technique_name="Phishing",
                tactic="Initial Access",
                confidence=80,
                rationale="Report describes a phishing email lure.",
            ),
            AttackMapping(
                technique_id="T9999",
                technique_name="Not A Real Technique",
                tactic="Bogus",
                confidence=90,
                rationale="Should be dropped -- not in the vendored taxonomy.",
            ),
        ],
        simulation_plan=[
            SimulationStep(
                technique_id="T1566",
                description="Send a synthetic phishing test email.",
                detection_idea="Alert on lookalike sender domains.",
            ),
            SimulationStep(
                technique_id="T9999",
                description="Should also be dropped.",
                detection_idea="n/a",
            ),
        ],
    )
    backend = FakeReportLLMBackend(fake_output)

    db_path = tmp_path / "test.db"
    out_dir = tmp_path / "analysis"

    result = analyze_report_url(_REPORT_URL, str(db_path), backend, str(out_dir))

    assert result["iocs"] == 2
    assert len(backend.calls) == 1

    conn = get_connection(db_path)
    try:
        source = conn.execute(
            "SELECT * FROM sources WHERE origin = ?", (_REPORT_URL,)
        ).fetchone()
        assert source["source_type"] == "ti_url"

        assert repo.get_indicator(conn, ioc_type="ip", normalized_value="203.0.113.50")
        assert repo.get_indicator(conn, ioc_type="domain", normalized_value="c2.example")
    finally:
        conn.close()

    report_path = Path(result["report_path"])
    assert report_path.exists()
    text = report_path.read_text()
    assert "T1566" in text
    assert "T9999" not in text  # dropped by the taxonomy-membership filter


@respx.mock
def test_analyze_report_url_with_no_backend_writes_stub_report(
    tmp_path: Path, monkeypatch
) -> None:
    _mock_report_fetch(monkeypatch)

    db_path = tmp_path / "test.db"
    out_dir = tmp_path / "analysis"

    result = analyze_report_url(_REPORT_URL, str(db_path), None, str(out_dir))

    assert result["iocs"] == 0
    report_path = Path(result["report_path"])
    assert "No LLM backend was available" in report_path.read_text()
