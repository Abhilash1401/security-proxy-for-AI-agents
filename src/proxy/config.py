"""Application configuration using Pydantic BaseSettings."""

from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or .env file."""

    jwt_secret: str = Field(
        min_length=32,
        validation_alias="JWT_SECRET",
    )
    audit_hmac_key: str = Field(
        min_length=32,
        validation_alias="AUDIT_HMAC_KEY",
    )
    jwt_algorithm: str = Field(default="HS256", validation_alias="JWT_ALGORITHM")
    downstream_tool_url: str = Field(validation_alias="DOWNSTREAM_TOOL_URL")
    groq_api_key: str | None = Field(
        default=None,
        validation_alias="GROQ_API_KEY",
    )
    groq_model: str = Field(
        default="openai/gpt-oss-20b",
        validation_alias="GROQ_MODEL",
    )
    openrouter_api_key: str | None = Field(
        default=None,
        validation_alias="OPENROUTER_API_KEY",
    )
    openrouter_model: str = Field(
        default="nvidia/nemotron-3.5-lightning:free",
        validation_alias="OPENROUTER_MODEL",
    )
    policy_path: Path = Field(
        default=Path(__file__).resolve().parents[2] / "policies" / "default_policies.yaml",
        validation_alias="POLICY_PATH",
    )
    forward_timeout_seconds: float = Field(
        default=10.0,
        validation_alias="FORWARD_TIMEOUT_SECONDS",
    )
    log_level: str = Field(default="INFO", validation_alias="LOG_LEVEL")

    @field_validator("jwt_algorithm")
    @classmethod
    def require_hmac_algorithm(cls, value: str) -> str:
        """Restrict symmetric JWT verification to supported HMAC algorithms."""
        if value not in {"HS256", "HS384", "HS512"}:
            raise ValueError("JWT_ALGORITHM must be HS256, HS384, or HS512.")
        return value

    @field_validator("downstream_tool_url")
    @classmethod
    def require_http_downstream_url(cls, value: str) -> str:
        """Require an absolute HTTP(S) base URL without embedded credentials."""
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "DOWNSTREAM_TOOL_URL must be an absolute HTTP(S) base URL "
                "without credentials, query, or fragment."
            )
        return value.rstrip("/")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        validate_default=True,
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
