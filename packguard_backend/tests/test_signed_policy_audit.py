"""Tests for Phase 2 Step (e): Ed25519 signed requests, per-user policy, and audit log."""

from __future__ import annotations

import hashlib
import json
import secrets
import time

from app.core.config import get_settings
from app.core.jwt_tokens import b64u_encode, ed25519_public_key, ed25519_sign


def _signed_headers(seed: bytes, key_id: str, body_bytes: bytes, *, ts: int | None = None, nonce: str | None = None):
    ts_str = str(ts if ts is not None else int(time.time()))
    nonce_str = nonce or secrets.token_urlsafe(12)
    msg = f"{ts_str}.{nonce_str}.".encode("utf-8") + body_bytes
    sig = b64u_encode(ed25519_sign(seed, msg))
    return {
        "X-PackGuard-Key-Id": key_id,
        "X-PackGuard-Timestamp": ts_str,
        "X-PackGuard-Nonce": nonce_str,
        "X-PackGuard-Signature": sig,
        "Content-Type": "application/json",
    }


def _link_with_ed25519(client, auth_headers, hostname="signed-laptop"):
    seed = secrets.token_bytes(32)
    pk = ed25519_public_key(seed)
    pk_b64 = b64u_encode(pk)
    key_id = "ed25519:" + hashlib.sha256(pk).hexdigest()[:16]

    start = client.post(
        "/v1/link/start",
        json={"hostname": hostname, "os": "Linux", "public_key": pk_b64, "key_id": key_id},
    ).json()
    confirm = client.post(
        "/v1/link/confirm",
        json={"user_code": start["user_code"]},
        headers=auth_headers,
    ).json()
    poll = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()
    return confirm["agent_id"], poll["agent_token"], seed, key_id


def test_signed_requests_valid_bad_stale_and_replay(client, auth_headers, monkeypatch):
    """Verify Ed25519 signed requests: valid passes; bad sig, stale timestamp, and replayed nonce fail."""
    settings = get_settings()
    agent_id, bearer_token, seed, key_id = _link_with_ed25519(client, auth_headers)

    from app.services.firebase_service import _MEMORY

    _MEMORY["scan_cache"]["sha_sig_ok"] = {
        "packageName": "six",
        "version": "1.16.0",
        "riskScore": 5.0,
        "riskLabel": "safe",
        "findings": [],
        "reasons": ["Clean"],
        "hardRuleTriggered": None,
        "scanId": "scan-sig",
    }
    payload = {
        "requested": ["six"],
        "items": [{"name": "six", "version": "1.16.0", "sha256": "sha_sig_ok", "filename": "six.whl"}],
    }
    body_bytes = json.dumps(payload).encode("utf-8")

    # Enforce strict Ed25519-only mode (disable Bearer fallback)
    monkeypatch.setattr(settings, "allow_bearer_agent_fallback", False)

    # 1. Bearer-only rejected when fallback is off
    bearer_only = client.post(
        "/v1/decisions/batch",
        content=body_bytes,
        headers={"Authorization": f"Bearer {bearer_token}", "Content-Type": "application/json"},
    )
    assert bearer_only.status_code == 401

    # 2. Valid Ed25519 signature WITHOUT Bearer succeeds
    hdrs = _signed_headers(seed, key_id, body_bytes, nonce="nonce-unique-1")
    ok = client.post("/v1/decisions/batch", content=body_bytes, headers=hdrs)
    assert ok.status_code == 200
    assert ok.json()["verdict"] == "ALLOW"

    # 3. Replayed nonce with same signature rejected (401)
    replayed = client.post("/v1/decisions/batch", content=body_bytes, headers=hdrs)
    assert replayed.status_code == 401
    assert "replay" in replayed.json()["detail"].lower()

    # 4. Bad signature / tampered body rejected (401), even if Bearer header is present
    tampered_body = json.dumps({**payload, "force": True}).encode("utf-8")
    bad_hdrs = {
        **_signed_headers(seed, key_id, body_bytes, nonce="nonce-unique-2"),
        "Authorization": f"Bearer {bearer_token}",
    }
    bad_sig = client.post("/v1/decisions/batch", content=tampered_body, headers=bad_hdrs)
    assert bad_sig.status_code == 401
    assert "signature" in bad_sig.json()["detail"].lower()

    # 5. Stale timestamp rejected (401)
    stale_hdrs = _signed_headers(seed, key_id, body_bytes, ts=int(time.time()) - 600, nonce="nonce-stale")
    stale = client.post("/v1/decisions/batch", content=body_bytes, headers=stale_hdrs)
    assert stale.status_code == 401
    assert "stale" in stale.json()["detail"].lower()


def test_policy_overrides_threshold_mode_lists_and_writes_audit(client, auth_headers):
    """Per-user GET/PUT /v1/policy overrides threshold, mode, allowlist/denylist, and audit records actions."""
    agent_id, bearer_token, seed, key_id = _link_with_ed25519(client, auth_headers, "policy-macbook")

    from app.services.firebase_service import _MEMORY

    _MEMORY["scan_cache"]["sha_mid"] = {
        "packageName": "mid-tool",
        "version": "1.0.0",
        "riskScore": 35.0,
        "riskLabel": "suspicious",
        "findings": [],
        "reasons": ["Medium score"],
        "hardRuleTriggered": None,
        "scanId": "scan-mid",
    }
    _MEMORY["scan_cache"]["sha_low"] = {
        "packageName": "banned-pkg",
        "version": "1.0.0",
        "riskScore": 5.0,
        "riskLabel": "safe",
        "findings": [],
        "reasons": ["Low score"],
        "hardRuleTriggered": None,
        "scanId": "scan-low",
    }

    # Default GET /v1/policy returns threshold 20.0
    p0 = client.get("/v1/policy", headers=auth_headers)
    assert p0.status_code == 200
    assert p0.json()["threshold"] == 20.0
    assert p0.json()["mode"] == "strict"

    # With default threshold 20, score 35 -> BLOCK
    r_before = client.post(
        "/v1/decisions/batch",
        json={"requested": ["mid-tool"], "items": [{"name": "mid-tool", "version": "1.0.0", "sha256": "sha_mid", "filename": "m.whl"}]},
        headers={"Authorization": f"Bearer {bearer_token}"},
    )
    assert r_before.json()["verdict"] == "BLOCK"

    # Update policy: raise threshold to 40, set denylist=["banned-pkg"]
    p1 = client.put(
        "/v1/policy",
        json={"threshold": 40.0, "denylist": ["banned-pkg"], "mode": "strict", "max_session": "4h"},
        headers=auth_headers,
    )
    assert p1.status_code == 200
    assert p1.json()["threshold"] == 40.0

    # Score 35 now -> ALLOW because threshold=40
    r_after = client.post(
        "/v1/decisions/batch",
        json={"requested": ["mid-tool"], "items": [{"name": "mid-tool", "version": "1.0.0", "sha256": "sha_mid", "filename": "m.whl"}]},
        headers={"Authorization": f"Bearer {bearer_token}"},
    )
    assert r_after.json()["verdict"] == "ALLOW"

    # Denylisted low-score pkg -> BLOCK
    r_deny = client.post(
        "/v1/decisions/batch",
        json={"requested": ["banned-pkg"], "items": [{"name": "banned-pkg", "version": "1.0.0", "sha256": "sha_low", "filename": "b.whl"}]},
        headers={"Authorization": f"Bearer {bearer_token}"},
    )
    assert r_deny.json()["verdict"] == "BLOCK"

    # Force override on denylisted pkg -> logged as force_override
    r_force = client.post(
        "/v1/decisions/batch",
        json={"requested": ["banned-pkg"], "force": True, "items": [{"name": "banned-pkg", "version": "1.0.0", "sha256": "sha_low", "filename": "b.whl"}]},
        headers={"Authorization": f"Bearer {bearer_token}"},
    )
    assert r_force.json()["verdict"] == "ALLOW"

    # Session start, kill switch, and agent revocation -> all recorded in audit log
    sess = client.post(
        "/v1/sessions",
        json={"agent_id": agent_id, "duration": "1h"},
        headers=auth_headers,
    ).json()
    client.delete(f"/v1/sessions/{sess['session_id']}?kill_switch=true", headers=auth_headers)
    client.delete(f"/v1/agents/{agent_id}", headers=auth_headers)

    # Query GET /v1/audit and test filters by laptop, package, verdict
    all_audit = client.get("/v1/audit", headers=auth_headers).json()["entries"]
    event_types = {e["event_type"] for e in all_audit}
    assert {"policy_updated", "install_blocked", "install_allowed", "force_override", "session_started", "session_ended", "agent_revoked"} <= event_types

    by_pkg = client.get("/v1/audit?package=banned-pkg", headers=auth_headers).json()["entries"]
    assert len(by_pkg) >= 2
    assert all("banned-pkg" in (e.get("package_name") or "") for e in by_pkg)

    by_verdict = client.get("/v1/audit?verdict=BLOCK", headers=auth_headers).json()["entries"]
    assert all(e["verdict"] == "BLOCK" for e in by_verdict)

    by_laptop = client.get(f"/v1/audit?agent_id={agent_id}", headers=auth_headers).json()["entries"]
    assert all(e["agent_id"] == agent_id for e in by_laptop)


def test_relinked_agent_with_same_key_id_authenticates_and_revoked_rejected(client, auth_headers):
    """Re-linking a laptop with the same Ed25519 keypair after revocation must succeed for the new token and reject the old one."""
    seed = secrets.token_bytes(32)
    pk = ed25519_public_key(seed)
    pub_b64 = b64u_encode(pk)
    key_id = "ed25519:" + hashlib.sha256(pk).hexdigest()[:16]

    def _link_once(hostname: str):
        start = client.post(
            "/v1/link/start",
            json={"hostname": hostname, "os": "Linux", "public_key": pub_b64, "key_id": key_id},
        ).json()
        confirm = client.post(
            "/v1/link/confirm",
            json={"user_code": start["user_code"]},
            headers=auth_headers,
        ).json()
        poll = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()
        return confirm["agent_id"], poll["agent_token"]

    # Link 1st agent and revoke it
    agent1_id, token1 = _link_once("laptop-v1")
    r_rev = client.delete(f"/v1/agents/{agent1_id}", headers=auth_headers)
    assert r_rev.status_code == 200

    # Re-link laptop with the exact same Ed25519 keypair
    agent2_id, token2 = _link_once("laptop-v2")
    assert agent2_id != agent1_id

    # New token + signature -> 200 OK on /v1/sessions/current
    r_ok = client.get(
        "/v1/sessions/current",
        headers={"Authorization": f"Bearer {token2}", **_signed_headers(seed, key_id, b"")},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["agent_id"] == agent2_id

    # Revoked token (even without signature headers) -> 401
    r_old = client.get(
        "/v1/sessions/current",
        headers={"Authorization": f"Bearer {token1}"},
    )
    assert r_old.status_code == 401

    # Invalid/unknown Bearer token -> 401
    r_bad = client.get(
        "/v1/sessions/current",
        headers={"Authorization": "Bearer pg_live_nonexistent_token_12345"},
    )
    assert r_bad.status_code == 401
