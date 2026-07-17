"""Opt-in only: excluded from every default `pytest` run via addopts = "-m 'not live_llm'"
in pyproject.toml. Run explicitly with `pytest -m live_llm`, and only with real credentials
(ANTHROPIC_API_KEY / LITELLM_BASE_URL+LITELLM_MODEL / a reachable OLLAMA_BASE_URL) configured
in the environment -- this test makes real outbound calls to whichever backends are set up.
"""

import pytest
from typer.testing import CliRunner

from cti.cli.main import app

runner = CliRunner()


@pytest.mark.live_llm
def test_verify_backends_live_real_call() -> None:
    result = runner.invoke(app, ["verify-backends"])
    assert result.exit_code == 0, result.output
