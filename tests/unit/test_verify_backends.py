from typer.testing import CliRunner

from cti.cli.main import app
from cti.llm.base import LLMResponse
from cti.llm.schemas import FindingLLMOutput, Severity

runner = CliRunner()


class _FakeOkBackend:
    def __init__(self, name: str) -> None:
        self.name = name

    def complete(self, *, system, user, response_schema=None, max_tokens=1024) -> LLMResponse:
        output = FindingLLMOutput(
            severity=Severity.low, confidence=10, summary="ok test summary", matched_indicator_value=None
        )
        return LLMResponse(
            text=output.model_dump_json(), parsed=output, raw={}, backend=self.name, model="fake-model"
        )


class _FakeFailBackend:
    def __init__(self, name: str) -> None:
        self.name = name

    def complete(self, *, system, user, response_schema=None, max_tokens=1024) -> LLMResponse:
        raise RuntimeError("simulated backend failure")


def _make_get_backend(config: dict):
    """config maps backend name -> 'ok' | 'fail' | (absent -> 'skip')."""

    def fake_get_backend(name: str | None = None):
        status = config.get(name, "skip")
        if status == "skip":
            raise RuntimeError(f"{name} backend not configured")
        if status == "fail":
            return _FakeFailBackend(name)
        return _FakeOkBackend(name)

    return fake_get_backend


def test_verify_backends_all_skipped_exits_zero(monkeypatch) -> None:
    monkeypatch.setattr("cti.cli.backends_cmd.get_backend", _make_get_backend({}))

    result = runner.invoke(app, ["verify-backends", "--backends", "claude,litellm,ollama"])

    assert result.exit_code == 0
    assert "skipped" in result.output


def test_verify_backends_mixed_ok_and_fail_exits_nonzero(monkeypatch) -> None:
    monkeypatch.setattr(
        "cti.cli.backends_cmd.get_backend",
        _make_get_backend({"claude": "ok", "litellm": "fail"}),
    )

    result = runner.invoke(app, ["verify-backends", "--backends", "claude,litellm"])

    assert result.exit_code == 1
    assert "ok" in result.output
    assert "fail" in result.output


def test_verify_backends_all_ok_exits_zero(monkeypatch) -> None:
    monkeypatch.setattr(
        "cti.cli.backends_cmd.get_backend",
        _make_get_backend({"claude": "ok", "ollama": "ok"}),
    )

    result = runner.invoke(app, ["verify-backends", "--backends", "claude,ollama"])

    assert result.exit_code == 0


def test_verify_backends_default_only_checks_claude_never_ollama_or_litellm(monkeypatch) -> None:
    requested_names = []

    def fake_get_backend(name: str | None = None):
        requested_names.append(name)
        raise RuntimeError(f"{name} backend not configured")

    monkeypatch.setattr("cti.cli.backends_cmd.get_backend", fake_get_backend)

    result = runner.invoke(app, ["verify-backends"])

    assert result.exit_code == 0
    assert requested_names == ["claude"]
