import json
from types import SimpleNamespace

import httpx
import pytest
import respx
from pydantic import BaseModel

from cti.llm.base import LLMOutputValidationError
from cti.llm.claude_backend import ClaudeBackend
from cti.llm.factory import get_backend
from cti.llm.litellm_backend import LiteLLMBackend
from cti.llm.ollama_backend import OllamaBackend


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


class _FakeLiteLLMChoice:
    def __init__(self, content: str) -> None:
        self.message = SimpleNamespace(content=content)


class _FakeLiteLLMResponse:
    def __init__(self, content: str) -> None:
        self.choices = [_FakeLiteLLMChoice(content)]

    def model_dump(self) -> dict:
        return {"choices": [{"message": {"content": self.choices[0].message.content}}]}


def _make_litellm_backend(monkeypatch, responses: list[str]) -> tuple[LiteLLMBackend, list[dict]]:
    responses_queue = list(responses)
    calls: list[dict] = []

    def fake_completion(**kwargs):
        calls.append(kwargs)
        return _FakeLiteLLMResponse(responses_queue.pop(0))

    monkeypatch.setattr("cti.llm.litellm_backend.litellm_completion", fake_completion)
    backend = LiteLLMBackend(model="test-model", api_base="http://fake-proxy", api_key="fake-key-not-real")
    return backend, calls


def test_litellm_complete_without_schema_returns_raw_text(monkeypatch) -> None:
    backend, calls = _make_litellm_backend(monkeypatch, ["hello from litellm"])

    result = backend.complete(system="you are helpful", user="hi")

    assert result.text == "hello from litellm"
    assert result.parsed is None
    assert result.backend == "litellm"
    assert result.model == "test-model"

    call = calls[0]
    assert call["model"] == "test-model"
    assert call["messages"] == [
        {"role": "system", "content": "you are helpful"},
        {"role": "user", "content": "hi"},
    ]
    assert call["api_base"] == "http://fake-proxy"


def test_litellm_complete_with_schema_valid_on_first_try(monkeypatch) -> None:
    backend, calls = _make_litellm_backend(monkeypatch, ['{"value": 42}'])

    result = backend.complete(system="sys", user="hi", response_schema=_DemoSchema)

    assert result.parsed == _DemoSchema(value=42)
    assert len(calls) == 1


def test_litellm_complete_with_schema_retries_once_then_succeeds(monkeypatch) -> None:
    backend, calls = _make_litellm_backend(monkeypatch, ["not json", '{"value": 7}'])

    result = backend.complete(system="sys", user="hi", response_schema=_DemoSchema)

    assert result.parsed == _DemoSchema(value=7)
    assert len(calls) == 2


def test_litellm_complete_with_schema_raises_after_failed_retry(monkeypatch) -> None:
    backend, _ = _make_litellm_backend(monkeypatch, ["nope", "still nope"])

    with pytest.raises(LLMOutputValidationError):
        backend.complete(system="sys", user="hi", response_schema=_DemoSchema)


def test_get_backend_raises_clear_error_without_litellm_config(monkeypatch) -> None:
    monkeypatch.delenv("LITELLM_BASE_URL", raising=False)
    monkeypatch.delenv("LITELLM_MODEL", raising=False)

    with pytest.raises(RuntimeError, match="LITELLM_BASE_URL"):
        get_backend("litellm")


def test_get_backend_resolves_litellm_backend_when_configured(monkeypatch) -> None:
    monkeypatch.setenv("LITELLM_BASE_URL", "http://fake-proxy")
    monkeypatch.setenv("LITELLM_MODEL", "test-model")

    backend = get_backend("litellm")

    assert backend.name == "litellm"
    assert isinstance(backend, LiteLLMBackend)


_OLLAMA_URL = "http://fake-ollama:11434/api/chat"


@respx.mock
def test_ollama_complete_without_schema_returns_raw_text() -> None:
    route = respx.post(_OLLAMA_URL).mock(
        return_value=httpx.Response(200, json={"message": {"content": "hello from ollama"}})
    )
    backend = OllamaBackend(model="test-model", base_url="http://fake-ollama:11434")

    result = backend.complete(system="sys", user="hi")

    assert result.text == "hello from ollama"
    assert result.parsed is None
    assert result.backend == "ollama"
    assert result.model == "test-model"
    assert route.called
    body = json.loads(route.calls.last.request.content)
    assert body["model"] == "test-model"
    assert body["messages"] == [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "hi"},
    ]


@respx.mock
def test_ollama_complete_with_schema_valid_on_first_try() -> None:
    respx.post(_OLLAMA_URL).mock(
        return_value=httpx.Response(200, json={"message": {"content": '{"value": 42}'}})
    )
    backend = OllamaBackend(model="test-model", base_url="http://fake-ollama:11434")

    result = backend.complete(system="sys", user="hi", response_schema=_DemoSchema)

    assert result.parsed == _DemoSchema(value=42)


@respx.mock
def test_ollama_complete_with_schema_retries_once_then_succeeds() -> None:
    route = respx.post(_OLLAMA_URL)
    route.side_effect = [
        httpx.Response(200, json={"message": {"content": "not json"}}),
        httpx.Response(200, json={"message": {"content": '{"value": 7}'}}),
    ]
    backend = OllamaBackend(model="test-model", base_url="http://fake-ollama:11434")

    result = backend.complete(system="sys", user="hi", response_schema=_DemoSchema)

    assert result.parsed == _DemoSchema(value=7)
    assert route.call_count == 2


@respx.mock
def test_ollama_complete_with_schema_raises_after_failed_retry() -> None:
    route = respx.post(_OLLAMA_URL)
    route.side_effect = [
        httpx.Response(200, json={"message": {"content": "nope"}}),
        httpx.Response(200, json={"message": {"content": "still nope"}}),
    ]
    backend = OllamaBackend(model="test-model", base_url="http://fake-ollama:11434")

    with pytest.raises(LLMOutputValidationError):
        backend.complete(system="sys", user="hi", response_schema=_DemoSchema)


def test_get_backend_resolves_ollama_backend_with_defaults(monkeypatch) -> None:
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)

    backend = get_backend("ollama")

    assert backend.name == "ollama"
    assert isinstance(backend, OllamaBackend)
