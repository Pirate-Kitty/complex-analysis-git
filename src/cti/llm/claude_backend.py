import json

from anthropic import Anthropic
from pydantic import BaseModel, ValidationError

from cti.llm.base import LLMOutputValidationError, LLMResponse


class ClaudeBackend:
    name = "claude"

    def __init__(self, api_key: str, model: str) -> None:
        self._client = Anthropic(api_key=api_key)
        self._model = model

    def _call(self, system: str, user: str, max_tokens: int) -> tuple[str, dict]:
        message = self._client.messages.create(
            model=self._model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        text = "".join(block.text for block in message.content if hasattr(block, "text"))
        return text, message.model_dump()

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
                        f"Claude output failed schema validation after retry: {retry_exc}"
                    ) from retry_exc

        return LLMResponse(text=text, parsed=parsed, raw=raw, backend=self.name, model=self._model)
