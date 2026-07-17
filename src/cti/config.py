from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Loaded from environment variables / a local .env file (see .env.example)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    db_path: str = Field("./cti.db", validation_alias="CTI_DB_PATH")
    log_level: str = Field("INFO", validation_alias="CTI_LOG_LEVEL")

    # No "default LLM backend" config field by design: backend selection is always
    # explicit (a CLI --backend/--backends flag), never driven by environment/config,
    # so an alternate backend can never be selected silently or as a fallback.

    claude_api_key: str | None = Field(None, validation_alias="ANTHROPIC_API_KEY")
    claude_model: str = Field(
        "claude-sonnet-4-5-20250929", validation_alias="CTI_CLAUDE_MODEL"
    )

    litellm_base_url: str | None = Field(None, validation_alias="LITELLM_BASE_URL")
    litellm_api_key: str | None = Field(None, validation_alias="LITELLM_API_KEY")
    litellm_model: str | None = Field(None, validation_alias="LITELLM_MODEL")

    ollama_base_url: str = Field(
        "http://localhost:11434", validation_alias="OLLAMA_BASE_URL"
    )
    ollama_model: str = Field("llama3.1", validation_alias="OLLAMA_MODEL")


def get_settings() -> Settings:
    return Settings()
