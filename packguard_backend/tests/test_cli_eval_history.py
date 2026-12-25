"""Regression tests ensuring ALLOWED and BLOCKED CLI evaluations persist to scan history & dashboard graph."""

from __future__ import annotations

import asyncio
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


def _link_agent(client, auth_headers, hostname="laptop-dev"):
    seed = secrets.token_bytes(32)
    pk_b64 = b64u_encode(ed25519_public_key(seed))
    key_id = "ed25519:" + pk_b64[:16]
    start = client.post(
        "/v1/link/start",
        json={"hostname": hostname, "os": "Windows", "public_key": pk_b64, "key_id": key_id},
    ).json()
    confirm = client.post(
        "/v1/link/confirm",
        json={"user_code": start["user_code"]},
        headers=auth_headers,
    ).json()
    poll = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()
    return confirm["agent_id"], poll["agent_token"], seed, key_id


def _signed_post_headers(body_bytes: bytes, seed: bytes, key_id: str, token: str):
    ts_str = str(int(time.time()))
    nonce_str = secrets.token_urlsafe(12)
    msg = f"{ts_str}.{nonce_str}.".encode("utf-8") + body_bytes
    sig = b64u_encode(ed25519_sign(seed, msg))
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "X-PackGuard-Key-Id": key_id,
        "X-PackGuard-Timestamp": ts_str,
        "X-PackGuard-Nonce": nonce_str,
        "X-PackGuard-Signature": sig,
    }


def _seed_cache(fb: FirebaseService, sha: str, name: str, version: str, score: float, label: str):
    asyncio.run(
        fb.save_scan_cache_by_sha256(
            sha,
            {
                "packageName": name,
                "version": version,
                "riskScore": score,
                "riskLabel": label,
                "findings": [{"category": "network", "title": "HTTP client", "severity": "low"}],
                "reasons": [f"Cached risk score {score}"],
                "knownVulnerabilities": [],
                "hardRuleTriggered": None,
                "needsBuildPenaltyApplied": False,
                "modelVersion": "rf_v1.0",
                "rulesVersion": "rules_v1.1",
            },
        )
    )


def test_allowed_cli_evaluation_cache_hit_appears_in_history_and_graph(client, isolated_in_memory_firebase):
    user_headers = {"Authorization": "Bearer dev:user-a:a@example.com"}
    agent_id, token, seed, key_id = _link_agent(client, user_headers, hostname="laptop-a")

    sha_req = "a" * 64
    sha_url = "b" * 64
    _seed_cache(isolated_in_memory_firebase, sha_req, "requests", "2.32.3", 8.0, "safe")
    _seed_cache(isolated_in_memory_firebase, sha_url, "urllib3", "2.2.2", 4.0, "safe")

    payload = {
        "requested": ["requests"],
        "items": [
            {"name": "requests", "version": "2.32.3", "sha256": sha_req, "filename": "requests-2.32.3-py3-none-any.whl", "needs_build": False, "parent": "requests"},
            {"name": "urllib3", "version": "2.2.2", "sha256": sha_url, "filename": "urllib3-2.2.2-py3-none-any.whl", "needs_build": False, "parent": "requests"},
        ],
        "threshold": 20.0,
        "idempotency_key": "idem-allow-1",
    }
    body_bytes = json.dumps(payload).encode("utf-8")
    resp = client.post("/v1/decisions/batch", content=body_bytes, headers=_signed_post_headers(body_bytes, seed, key_id, token))
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "ALLOW"
    assert data["persisted"] is True
    assert data["scan_id"]

    hist = client.get("/api/v1/scan/history?limit=12", headers=user_headers)
    assert hist.status_code == 200
    items = hist.json()["items"]
    assert len(items) == 1
    assert items[0]["scanId"] == data["scan_id"]
    assert items[0]["type"] == "cli_install"
    assert items[0]["inputPackageName"] == "requests"
    assert items[0]["packageCount"] == 2
    assert items[0]["overallRiskScore"] == pytest.approx(8.0)
    assert items[0]["overallRiskLevel"] == "safe"
    assert items[0]["verdict"] == "ALLOW"
    assert items[0]["agentId"] == agent_id
    assert items[0]["hostname"] == "laptop-a"
    assert items[0]["status"] == "completed"

    # Both evaluated packages saved in scan_results
    results = asyncio.run(isolated_in_memory_firebase.get_scan_results("user-a", data["scan_id"]))
    assert len(results) == 2


def test_blocked_cli_evaluation_persists_with_ownership_and_idempotency(client, isolated_in_memory_firebase):
    user_a_headers = {"Authorization": "Bearer dev:user-a:a@example.com"}
    user_b_headers = {"Authorization": "Bearer dev:user-b:b@example.com"}
    agent_id, token, seed, key_id = _link_agent(client, user_a_headers, hostname="laptop-sec")

    sha_req = "c" * 64
    _seed_cache(isolated_in_memory_firebase, sha_req, "requests", "2.32.3", 15.0, "safe")

    payload = {
        "requested": ["requests"],
        "items": [
            {"name": "requests", "version": "2.32.3", "sha256": sha_req, "filename": "requests-2.32.3-py3-none-any.whl", "needs_build": False, "parent": "requests"},
        ],
        "threshold": 5.0,
        "idempotency_key": "idem-block-1",
    }
    body_bytes = json.dumps(payload).encode("utf-8")

    # 1. First submission -> BLOCKED & persisted
    r1 = client.post("/v1/decisions/batch", content=body_bytes, headers=_signed_post_headers(body_bytes, seed, key_id, token))
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["verdict"] == "BLOCK"
    assert d1["persisted"] is True
    assert d1["scan_id"]

    # 2. Retry with same idempotency_key -> returns same scan_id/install_id without duplicate
    r2 = client.post("/v1/decisions/batch", content=body_bytes, headers=_signed_post_headers(body_bytes, seed, key_id, token))
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["scan_id"] == d1["scan_id"]
    assert d2["install_id"] == d1["install_id"]

    # 3. Appears once in user-a's scan history with BLOCK verdict and non-safe risk level
    hist_a = client.get("/api/v1/scan/history?limit=12", headers=user_a_headers)
    assert hist_a.status_code == 200
    items_a = hist_a.json()["items"]
    assert len(items_a) == 1
    assert items_a[0]["verdict"] == "BLOCK"
    assert items_a[0]["overallRiskScore"] == pytest.approx(15.0)
    assert items_a[0]["overallRiskLevel"] == "suspicious"
    assert items_a[0]["agentId"] == agent_id
    assert items_a[0]["hostname"] == "laptop-sec"

    # 4. User-b does NOT see user-a's CLI evaluation
    hist_b = client.get("/api/v1/scan/history?limit=12", headers=user_b_headers)
    assert hist_b.status_code == 200
    assert hist_b.json()["items"] == []
