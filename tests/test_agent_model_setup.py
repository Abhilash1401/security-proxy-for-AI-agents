from pydantic_ai.models.fallback import FallbackModel

from proxy.config import Settings
from scripts.run_real_agent import _build_model


def test_groq_is_primary_and_openrouter_is_fallback() -> None:
    settings = Settings(
        _env_file=None,
        jwt_secret="test-jwt-signing-secret-that-is-at-least-32-bytes",
        audit_hmac_key="test-audit-signing-secret-that-is-at-least-32-bytes",
        downstream_tool_url="http://localhost:8001",
        groq_api_key="groq-test-key",
        openrouter_api_key="openrouter-test-key",
        openrouter_model="fallback-test-model",
    )

    model = _build_model(settings)

    assert isinstance(model, FallbackModel)
    assert [candidate.model_name for candidate in model.models] == [
        "openai/gpt-oss-20b",
        "fallback-test-model",
    ]


def test_uses_openrouter_when_groq_key_is_not_configured() -> None:
    settings = Settings(
        _env_file=None,
        jwt_secret="test-jwt-signing-secret-that-is-at-least-32-bytes",
        audit_hmac_key="test-audit-signing-secret-that-is-at-least-32-bytes",
        downstream_tool_url="http://localhost:8001",
        openrouter_api_key="openrouter-test-key",
        openrouter_model="fallback-test-model",
    )

    model = _build_model(settings)

    assert model.model_name == "fallback-test-model"
