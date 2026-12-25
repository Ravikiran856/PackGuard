"""Application settings loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Optional

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_BACKEND_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(_BACKEND_ROOT / ".env", ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PackGuard API"
    api_v1_prefix: str = "/api/v1"
    debug: bool = False

    # Firebase
    firebase_credentials_path: Optional[str] = None
    firebase_project_id: Optional[str] = None

    # ML artifact
    model_path: str = str(_BACKEND_ROOT / "ml" / "artifacts" / "risk_random_forest.pkl")

    @field_validator("model_path", mode="after")
    @classmethod
    def resolve_model_path(cls, v: str) -> str:
        p = Path(v)
        if not p.is_absolute():
            return str(_BACKEND_ROOT / p)
        return str(p)
    model_version: str = "rf_v1.0"
    rules_version: str = "rules_v1.1"

    # PyPI
    pypi_base_url: str = "https://pypi.org/pypi"
    pypi_timeout_seconds: float = 30.0
    pypi_max_retries: int = 2

    # OSV.dev CVE lookup
    osv_base_url: str = "https://api.osv.dev/v1"
    osv_timeout_seconds: float = 8.0

    # Scan limits
    dependency_graph_max_depth: int = 3
    max_requirements_packages: int = 50
    scan_worker_concurrency: int = 6
    scan_item_timeout_seconds: float = 90.0

    # Redis (optional — used by slowapi / Celery in production)
    redis_url: Optional[str] = None

    # Rate limiting
    rate_limit_enabled: bool = True
    rate_limit_default: str = "60/minute"
    rate_limit_scan: str = "10/minute"

    # Dev fallback when Firebase credentials are absent
    allow_dev_auth_bypass: bool = False

    # Install gate policy & device linking
    install_gate_threshold: float = 20.0
    fail_mode: str = "closed"
    max_file_mb: int = 50
    link_code_expire_seconds: int = 600
    link_poll_interval: int = 2
    max_confirm_attempts: int = 5
    lockout_minutes: int = 15

    # Phase 2 Feature Flags (hooks provided, inactive in Phase 1)
    session_required: bool = False
    policy_mode: str = "strict"
    approval_timeout_seconds: int = 120  # 2 minutes default before DENY

    # Phase 2 Session Settings
    session_max_duration_seconds: int = 28800  # 8h max configurable
    session_jwt_secret: Optional[str] = None
    session_jwt_private_key: Optional[str] = None

    # Phase 2 Signed Agent Request Settings
    allow_bearer_agent_fallback: bool = True  # Set false to strictly require Ed25519 signatures
    request_signature_max_skew_seconds: int = 300

    # Phase 3 Production & Hardening Settings
    environment: str = "development"  # "development" | "production"
    cors_allowed_origins: str = "http://localhost:3000,http://127.0.0.1:8000"
    max_request_body_bytes: int = 2 * 1024 * 1024  # 2 MiB default request size cap
    sentry_dsn: Optional[str] = None


_PLACEHOLDER_SECRETS = {
    "change-me",
    "changeme",
    "replace-me",
    "your-secret-here",
    "secret",
    "password",
    "default",
    "test-secret",
    "replace-with-random-256bit-secret-in-prod",
}


def _validate_secret_strength(secret: str, env_name: str = "SESSION_JWT_SECRET") -> None:
    if not secret:
        raise ValueError(
            f"Startup failed: {env_name} is required. "
            "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(48))\""
        )
    lowered = secret.lower()
    if (
        lowered in _PLACEHOLDER_SECRETS
        or lowered.startswith("change-me")
        or lowered.startswith("replace-with")
        or lowered.startswith("<")
    ):
        raise ValueError(
            f"Startup failed: {env_name} uses a placeholder value. "
            "Generate a real secret with: python -c \"import secrets; print(secrets.token_urlsafe(48))\""
        )
    if len(secret) < 32 or len(set(secret)) < 8:
        raise ValueError(
            f"Startup failed: {env_name} is too weak (must be at least 32 high-entropy characters)."
        )


def validate_security_config(settings: Settings) -> None:
    """
    Fail startup cleanly with a clear error if security-sensitive configuration
    is missing, placeholder, weak, or unsafe in production mode.
    """
    is_prod = (settings.environment or "").strip().lower() == "production"

    if is_prod and settings.allow_dev_auth_bypass:
        raise ValueError(
            "Startup failed: ALLOW_DEV_AUTH_BYPASS=true is forbidden when ENVIRONMENT=production."
        )

    origins = [o.strip() for o in (settings.cors_allowed_origins or "").split(",") if o.strip()]
    if is_prod and (not origins or "*" in origins):
        raise ValueError(
            "Startup failed: CORS_ALLOWED_ORIGINS cannot be wildcard ('*') or empty in production."
        )

    if (settings.session_required or is_prod) and not (settings.session_jwt_private_key or "").strip():
        _validate_secret_strength((settings.session_jwt_secret or "").strip())


@lru_cache
def get_settings() -> Settings:
    return Settings()
