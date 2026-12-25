"""Startup security configuration tests for Phase 3 Step (a)."""

from __future__ import annotations

import secrets

import pytest

from app.core.config import Settings, get_settings, validate_security_config
from main import create_app


def test_startup_allows_dev_profile_without_jwt_secret():
    s = Settings(
        allow_dev_auth_bypass=True,
        session_required=False,
        policy_mode="strict",
        session_jwt_secret=None,
    )
    validate_security_config(s)


@pytest.mark.parametrize(
    "bad_secret",
    [
        None,
        "",
        "   ",
        "change-me",
        "Change-Me",
        "replace-with-random-256bit-secret-in-prod",
        "short-secret-under-32-chars",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",  # low entropy repeated char
    ],
)
def test_startup_rejects_missing_placeholder_or_weak_jwt_secret(bad_secret, monkeypatch):
    monkeypatch.setenv("SESSION_REQUIRED", "true")
    if bad_secret is None:
        monkeypatch.delenv("SESSION_JWT_SECRET", raising=False)
    else:
        monkeypatch.setenv("SESSION_JWT_SECRET", bad_secret)
    get_settings.cache_clear()
    try:
        with pytest.raises(ValueError, match="SESSION_JWT_SECRET"):
            create_app()
    finally:
        get_settings.cache_clear()


def test_startup_accepts_strong_jwt_secret_in_secure_profile(monkeypatch):
    # Generated strictly in-memory for test duration; never written to repo
    monkeypatch.setenv("SESSION_REQUIRED", "true")
    monkeypatch.setenv("POLICY_MODE", "approval")
    monkeypatch.setenv("ALLOW_BEARER_AGENT_FALLBACK", "false")
    monkeypatch.setenv("ALLOW_DEV_AUTH_BYPASS", "false")
    monkeypatch.setenv("SESSION_JWT_SECRET", secrets.token_urlsafe(48))
    get_settings.cache_clear()
    try:
        app = create_app()
        assert app is not None
    finally:
        get_settings.cache_clear()
