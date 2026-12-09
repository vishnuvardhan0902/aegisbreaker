"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Pydantic settings for OWASP AI Security Demo."""

    gemini_api_key: str = ""
    gemma_model: str = "gemma-4-26b-a4b-it"
    embedding_model: str = "gemini-embedding-001"
    planner_hmac_secret: str = "dev-planner-secret-change-me"
    executor_hmac_secret: str = "dev-executor-secret-change-me"
    registry_signing_secret: str = "dev-registry-secret-change-me"
    app_env: str = "development"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
