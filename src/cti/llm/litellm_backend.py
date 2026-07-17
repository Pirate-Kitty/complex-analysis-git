import json

from litellm import completion as litellm_completion
from pydantic import BaseModel, ValidationError

from cti.llm.base import LLMOutputValidationError, LLMResponse


class LiteLLMBackend:
    name = "litellm"

    def __init__(
        self, model: str, api_base: str | None = None, api_key: str | None = None
    ) -> None:
        self._model = model
        self._api_base = api_base
        self._api_key = api_key

    def _call(self, system: str, user: str, max_tokens: int) -> tuple[str, dict]:
        response = litellm_completion(
            model=self._model,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            api_base=self._api_base,
            api_key=self._api_key,
            max_tokens=max_tokens,
        )
        text = response.choices[0].message.content or ""
        raw = response.model_dump() if hasattr(response, "model_dump") else dict(response)
        return text, raw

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
                        f"LiteLLM output failed schema validation after retry: {retry_exc}"
                    ) from retry_exc

        return LLMResponse(text=text, parsed=parsed, raw=raw, backend=self.name, model=self._model)
