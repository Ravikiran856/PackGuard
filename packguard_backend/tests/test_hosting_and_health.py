"""Phase 3 Step (f): Health and readiness endpoint tests."""

from __future__ import annotations

from app.core.config import get_settings


def test_health_and_readiness_endpoints(client):
    h = client.get("/v1/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"

    r = client.get("/v1/ready")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ready"
    assert data["checks"]["model"] is True


def test_readiness_returns_503_when_production_firestore_disconnected(client, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "environment", "production")
    r = client.get("/v1/ready")
    assert r.status_code == 503
    assert r.json()["status"] == "not_ready"
    assert r.json()["checks"]["firestore"] == "disconnected"
