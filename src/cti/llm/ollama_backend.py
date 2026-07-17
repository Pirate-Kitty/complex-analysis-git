import json

import httpx
from pydantic import BaseModel, ValidationError

from cti.llm.base import LLMOutputValidationError, LLMResponse


class OllamaBackend:
    """Local/air-gapped backend: raw HTTP calls to a local Ollama server, no SDK, no API key."""

    name = "ollama"

    def __init__(self, model: str, base_url: str = "http://localhost:11434") -> None:
        self._model = model
        self._base_url = base_url.rstrip("/")

    def _call(self, system: str, user: str, max_tokens: int) -> tuple[str, dict]:
        response = httpx.post(
            f"{self._base_url}/api/chat",
            json={
                "model": self._model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "stream": False,
                "options": {"num_predict": max_tokens},
            },
            timeout=60.0,
        )
        response.raise_for_status()
        data = response.json()
        text = data.get("message", {}).get("content", "")
        return text, data

    def complete(
        self,
        *,
        system: str,
        user: str,
        response_schema: type[BaseModel] | None = None,
        max_tokens: int = 1024,
    ) -> LLMResponse:
        effective_system = system
        if response_schema is not None:
            schema_json = response_schema.model_json_schema()
            effective_system = (
                f"{system}\n\nRespond with ONLY a single JSON object matching this schema, "
                f"no other text:\n{json.dumps(schema_json)}"
            )

        text, raw = self._call(effective_system, user, max_tokens)

        parsed = None
        if response_schema is not None:
            try:
                parsed = response_schema.model_validate_json(text)
            except ValidationError as exc:
                repair_system = (
                    f"{effective_system}\n\nYour previous response was invalid: {exc}\n"
                    "Respond again with ONLY the corrected JSON object, no other text."
                )
                text, raw = self._call(repair_system, user, max_tokens)
                try:
                    parsed = response_schema.model_validate_json(text)
                except ValidationError as retry_exc:
                    raise LLMOutputValidationError(
                        f"Ollama output failed schema validation after retry: {retry_exc}"
                    ) from retry_exc

        return LLMResponse(text=text, parsed=parsed, raw=raw, backend=self.name, model=self._model)
