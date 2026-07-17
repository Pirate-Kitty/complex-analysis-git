import pytest

from cti.llm.base import LLMResponse
from cti.llm.schemas import FindingLLMOutput, Severity


class FakeLLMBackend:
    name = "fake"

    def __init__(self, output: FindingLLMOutput | None = None) -> None:
        self._output = output or FindingLLMOutput(
            severity=Severity.medium,
            confidence=60,
            summary="Deterministic fake LLM finding for testing.",
            matched_indicator_value=None,
        )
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


@pytest.fixture
def fake_llm_backend(monkeypatch) -> FakeLLMBackend:
    backend = FakeLLMBackend()
    monkeypatch.setattr("cti.cli.analyze.get_backend", lambda name=None: backend)
    return backend
