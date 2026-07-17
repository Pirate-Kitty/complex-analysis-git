from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel


class LLMResponse(BaseModel):
    text: str
    parsed: Any = None
    raw: dict = {}
    backend: str
    model: str


class LLMOutputValidationError(Exception):
    """Raised when a backend's output can't be validated against the requested schema."""


@runtime_checkable
class LLMBackend(Protocol):
    name: str

    def complete(
        self,
        *,
        system: str,
        user: str,
        response_schema: type[BaseModel] | None = None,
        max_tokens: int = 1024,
    ) -> LLMResponse: ...
