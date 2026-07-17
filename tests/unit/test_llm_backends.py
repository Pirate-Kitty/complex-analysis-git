from types import SimpleNamespace

import pytest
from pydantic import BaseModel

from cti.llm.base import LLMOutputValidationError
from cti.llm.claude_backend import ClaudeBackend
from cti.llm.factory import get_backend


class _DemoSchema(BaseModel):
    value: int


class _FakeMessage:
    def __init__(self, text: str) -> None:
        self._text = text
        self.content = [SimpleNamespace(text=text)]

    def model_dump(self) -> dict:
        return {"content": [{"text": self._text}]}


class _FakeMessagesResource:
    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.calls: list[dict] = []

    def create(self, **kwargs) -> _FakeMessage:
        self.calls.append(kwargs)
        return _FakeMessage(self._responses.pop(0))


class _FakeAnthropicClient:
    def __init__(self, responses: list[str]) -> None:
        self.messages = _FakeMessagesResource(responses)


def _make_backend(monkeypatch, responses: list[str]) -> tuple[ClaudeBackend, _FakeAnthropicClient]:
    fake_client = _FakeAnthropicClient(responses)
    monkeypatch.setattr(
        "cti.llm.claude_backend.Anthropic", lambda api_key: fake_client
    )
    backend = ClaudeBackend(api_key="test-key-not-real", model="test-model")
    return backend, fake_client


def test_complete_without_schema_returns_raw_text(monkeypatch) -> None:
    backend, fake_client = _make_backend(monkeypatch, ["hello world"])

    result = backend.complete(system="you are helpful", user="hi")

    assert result.text == "hello world"
    assert result.parsed is None
    assert result.backend == "claude"
    assert result.model == "test-model"

    call = fake_client.messages.calls[0]
    assert call["model"] == "test-model"
    assert call["messages"] == [{"role": "user", "content": "hi"}]
    assert call["system"] == "you are helpful"


def test_complete_with_schema_valid_on_first_try(monkeypatch) -> None:
    backend, fake_client = _make_backend(monkeypatch, ['{"value": 42}'])

    result = backend.complete(system="sys", user="hi", response_schema=_DemoSchema)

    assert result.parsed == _DemoSchema(value=42)
    assert len(fake_client.messages.calls) == 1


def test_complete_with_schema_retries_once_then_succeeds(monkeypatch) -> None:
    backend, fake_client = _make_backend(monkeypatch, ["not json", '{"value": 7}'])

    result = backend.complete(system="sys", user="hi", response_schema=_DemoSchema)

    assert result.parsed == _DemoSchema(value=7)
    assert len(fake_client.messages.calls) == 2


def test_complete_with_schema_raises_after_failed_retry(monkeypatch) -> None:
    backend, _ = _make_backend(monkeypatch, ["nope", "still nope"])

    with pytest.raises(LLMOutputValidationError):
        backend.complete(system="sys", user="hi", response_schema=_DemoSchema)


def test_get_backend_raises_clear_error_without_api_key(monkeypatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("CTI_LLM_BACKEND", "claude")

    with pytest.raises(RuntimeError, match="ANTHROPIC_API_KEY"):
        get_backend()


def test_get_backend_resolves_claude_backend_when_key_present(monkeypatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")

    backend = get_backend("claude")

    assert backend.name == "claude"
    assert isinstance(backend, ClaudeBackend)
