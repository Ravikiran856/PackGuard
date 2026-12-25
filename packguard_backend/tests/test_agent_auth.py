"""Backend agent authentication tests (Bearer + Ed25519 signature, revocation, replay, skew)."""

from __future__ import annotations

import json
import secrets
import time

import pytest

from app import deps
from app.core.config import Settings
from app.core.jwt_tokens import b64u_encode, ed25519_public_key, ed25519_sign
from app.services.firebase_service import FirebaseService


@pytest.fixture(autouse=True)
def isolated_in_memory_firebase(client, monkeypatch):
    """Force in-memory FirebaseService so tests never hit production Firestore."""
    orig_get_fb = deps.get_firebase_service
    orig_get_fb.cache_clear()
    mem_settings = Settings(firebase_credentials_path=None, allow_dev_auth_bypass=True)
    mem_fb = FirebaseService(mem_settings)
    mem_fb._db = None
    monkeypatch.setattr(deps, "get_firebase_service", lambda: mem_fb)
    monkeypatch.setattr("app.core.config.get_settings", lambda: mem_settings)
    monkeypatch.setattr("app.core.security.get_settings", lambda: mem_settings)
    client.app.dependency_overrides[orig_get_fb] = lambda: mem_fb
    yield mem_fb
    client.app.dependency_overrides.clear()
    orig_get_fb.cache_clear()


def _link_ed25519_agent(client, auth_headers, hostname="auth-test-host"):
    seed = secrets.token_bytes(32)
    pk = ed25519_public_key(seed)
    pk_b64 = b64u_encode(pk)
    key_id = "ed25519:" + pk_b64[:16]
    start = client.post(
        "/v1/link/start",
        json={"hostname": hostname, "os": "Windows", "public_key": pk_b64, "key_id": key_id},
    )
    assert start.status_code == 200
    start_data = start.json()

    confirm = client.post(
        "/v1/link/confirm",
        json={"user_code": start_data["user_code"]},
        headers=auth_headers,
    )
    assert confirm.status_code == 200
    confirm_data = confirm.json()

    poll = client.get(f"/v1/link/poll?device_code={start_data['device_code']}")
    assert poll.status_code == 200
    poll_data = poll.json()
    assert poll_data["status"] == "approved"
    assert poll_data["agent_token"].startswith("pg_live_")

    return confirm_data["agent_id"], poll_data["agent_token"], seed, key_id


def _sign_headers(body_bytes: bytes, seed: bytes, key_id: str, token: str, *, ts: str | None = None, nonce: str | None = None):
    ts_str = ts or str(int(time.time()))
    nonce_str = nonce or secrets.token_urlsafe(12)
    msg = f"{ts_str}.{nonce_str}.".encode("utf-8") + body_bytes
    sig = b64u_encode(ed25519_sign(seed, msg))
    return {
        "Authorization": f"Bearer {token}",
        "X-PackGuard-Key-Id": key_id,
        "X-PackGuard-Timestamp": ts_str,
        "X-PackGuard-Nonce": nonce_str,
        "X-PackGuard-Signature": sig,
    }


def test_valid_agent_auth_succeeds_on_sessions_current(client, auth_headers):
    agent_id, token, seed, key_id = _link_ed25519_agent(client, auth_headers)
    headers = _sign_headers(b"", seed, key_id, token)

    resp = client.get("/v1/sessions/current", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["agent_id"] == agent_id
    assert data["active"] is False


def test_invalid_bearer_token_without_signature_returns_401(client):
    resp = client.get(
        "/v1/sessions/current",
        headers={"Authorization": "Bearer pg_live_nonexistent_token"},
    )
    assert resp.status_code == 401
    assert "not recognized" in resp.json()["detail"].lower()


def test_revoked_agent_returns_401(client, auth_headers):
    agent_id, token, seed, key_id = _link_ed25519_agent(client, auth_headers)

    revoke = client.delete(f"/api/v1/agents/{agent_id}", headers=auth_headers)
    assert revoke.status_code == 200

    # Signed request against revoked agent -> 401
    headers = _sign_headers(b"", seed, key_id, token)
    resp_signed = client.get("/v1/sessions/current", headers=headers)
    assert resp_signed.status_code == 401
    assert "revoked" in resp_signed.json()["detail"].lower()

    # Bearer-only request against revoked agent -> 401
    resp_bearer = client.get(
        "/v1/sessions/current",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp_bearer.status_code == 401
    assert "revoked" in resp_bearer.json()["detail"].lower()


def test_invalid_ed25519_signature_returns_401(client, auth_headers):
    _, token, seed, key_id = _link_ed25519_agent(client, auth_headers)
    wrong_seed = secrets.token_bytes(32)
    headers = _sign_headers(b"", wrong_seed, key_id, token)

    resp = client.get("/v1/sessions/current", headers=headers)
    assert resp.status_code == 401
    assert "signature" in resp.json()["detail"].lower()


def test_stale_timestamp_returns_401(client, auth_headers):
    _, token, seed, key_id = _link_ed25519_agent(client, auth_headers)
    stale_ts = str(int(time.time()) - 900)
    headers = _sign_headers(b"", seed, key_id, token, ts=stale_ts)

    resp = client.get("/v1/sessions/current", headers=headers)
    assert resp.status_code == 401
    assert "stale request timestamp" in resp.json()["detail"].lower()


def test_replayed_nonce_returns_401(client, auth_headers):
    _, token, seed, key_id = _link_ed25519_agent(client, auth_headers)
    nonce = secrets.token_urlsafe(12)
    headers = _sign_headers(b"", seed, key_id, token, nonce=nonce)

    first = client.get("/v1/sessions/current", headers=headers)
    assert first.status_code == 200

    second = client.get("/v1/sessions/current", headers=headers)
    assert second.status_code == 401
    assert "replayed request nonce" in second.json()["detail"].lower()
