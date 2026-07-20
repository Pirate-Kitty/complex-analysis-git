from pathlib import Path

import pytest

from cti.reporting.markdown import _safe_filename_stem, write_markdown_report


@pytest.mark.parametrize(
    "adversarial_url",
    [
        "http://evil.example/../../etc/passwd",
        "http://evil.example/report?x=..%2F..%2Fetc%2Fpasswd",
        "http://evil.example:8080/a/b/c",
    ],
)
def test_safe_filename_stem_has_no_path_separators(adversarial_url: str) -> None:
    stem = _safe_filename_stem(adversarial_url)

    assert "/" not in stem
    assert "\\" not in stem
    assert ".." not in stem
    assert "\n" not in stem


def test_write_markdown_report_stays_under_out_dir(tmp_path: Path) -> None:
    out_dir = tmp_path / "analysis"

    path = write_markdown_report("http://evil.example/../../etc/passwd", None, str(out_dir))

    assert path.exists()
    assert out_dir.resolve() in path.resolve().parents


def test_write_markdown_report_none_output_writes_stub(tmp_path: Path) -> None:
    out_dir = tmp_path / "analysis"

    path = write_markdown_report("http://report.example/writeup", None, str(out_dir))

    assert "No LLM backend was available" in path.read_text()
