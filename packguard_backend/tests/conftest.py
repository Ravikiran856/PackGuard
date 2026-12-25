"""Pytest fixtures for PackGuard backend tests."""

from __future__ import annotations

import os
import matplotlib
matplotlib.use("Agg")

import pytest
from fastapi.testclient import TestClient

# Enable dev auth bypass before app import
os.environ.setdefault("ALLOW_DEV_AUTH_BYPASS", "true")

from main import create_app  # noqa: E402


@pytest.fixture
def client() -> TestClient:
    from app.api.v1.endpoints.decisions import cancel_pending_approval_timers
    from app.core.rate_limit import limiter
    from app.services import firebase_service as fb_mod
    from app.services.event_broker import agent_event_broker

    # Reset in-memory Firestore, timers, rate-limit storage & event broker between tests
    cancel_pending_approval_timers()
    limiter._storage.reset()
    for key in fb_mod._MEMORY:
        fb_mod._MEMORY[key].clear()
    agent_event_broker.clear()
    app = create_app()
    return TestClient(app)


@pytest.fixture
def auth_headers() -> dict[str, str]:
    return {"Authorization": "Bearer dev:pytest-user:pytest@example.com"}
