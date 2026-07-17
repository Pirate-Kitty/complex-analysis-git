from cti.config import get_settings
from cti.llm.base import LLMBackend
from cti.llm.claude_backend import ClaudeBackend
from cti.llm.litellm_backend import LiteLLMBackend
from cti.llm.ollama_backend import OllamaBackend


def get_backend(name: str) -> LLMBackend:
    """Resolve an LLM backend by name. `name` must be explicit -- there is no
    config-driven default, so an alternate backend (litellm/ollama) can only ever
    be selected by the caller explicitly passing its name (e.g. a CLI --backend flag),
    never silently via environment/config.
    """
    settings = get_settings()
    backend_name = name

    if backend_name == "claude":
        if not settings.claude_api_key:
            raise RuntimeError(
                "Claude backend requires ANTHROPIC_API_KEY to be set (see .env.example)."
            )
        return ClaudeBackend(api_key=settings.claude_api_key, model=settings.claude_model)

    if backend_name == "litellm":
        missing = []
        if not settings.litellm_base_url:
            missing.append("LITELLM_BASE_URL")
        if not settings.litellm_model:
            missing.append("LITELLM_MODEL")
        if missing:
            raise RuntimeError(
                f"LiteLLM backend requires {', '.join(missing)} to be set (see .env.example)."
            )
        return LiteLLMBackend(
            model=settings.litellm_model,
            api_base=settings.litellm_base_url,
            api_key=settings.litellm_api_key,
        )

    if backend_name == "ollama":
        return OllamaBackend(model=settings.ollama_model, base_url=settings.ollama_base_url)

    raise RuntimeError(f"Unknown or not-yet-configured LLM backend: {backend_name!r}")
