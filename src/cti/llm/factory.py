from cti.config import get_settings
from cti.llm.base import LLMBackend
from cti.llm.claude_backend import ClaudeBackend


def get_backend(name: str | None = None) -> LLMBackend:
    settings = get_settings()
    backend_name = name or settings.llm_backend

    if backend_name == "claude":
        if not settings.claude_api_key:
            raise RuntimeError(
                "Claude backend requires ANTHROPIC_API_KEY to be set (see .env.example)."
            )
        return ClaudeBackend(api_key=settings.claude_api_key, model=settings.claude_model)

    raise RuntimeError(f"Unknown or not-yet-configured LLM backend: {backend_name!r}")
