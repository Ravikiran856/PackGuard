"""Phase 3 Step (d): Abuse tests, archive safety tests, production checks, and log redaction."""

from __future__ import annotations

import io
import json
import secrets
import stat
import tarfile
import time
import zipfile
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import Settings, get_settings, validate_security_config
from app.core.jwt_tokens import (
    SessionJWTError,
    b64u_encode,
    create_session_jwt,
    ed25519_public_key,
    ed25519_sign,
    verify_session_jwt,
)
from app.core.logging_config import redact_secrets
from app.services.archive_safety import UnsafeArchiveError, safe_extract_archive


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _link_ed25519_agent(client, auth_headers, hostname="sec-host"):
    seed = secrets.token_bytes(32)
    pk = ed25519_public_key(seed)
    pk_b64 = b64u_encode(pk)
    key_id = "ed25519:" + pk_b64[:16]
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
    return start["device_code"], confirm["agent_id"], poll["agent_token"], seed, key_id


def _signed_post(client, path, payload, seed, key_id, *, nonce=None, extra_headers=None):
    body_bytes = json.dumps(payload).encode("utf-8")
    ts_str = str(int(time.time()))
    nonce_str = nonce or secrets.token_urlsafe(12)
    msg = f"{ts_str}.{nonce_str}.".encode("utf-8") + body_bytes
    sig = b64u_encode(ed25519_sign(seed, msg))
    headers = {
        "X-PackGuard-Key-Id": key_id,
        "X-PackGuard-Timestamp": ts_str,
        "X-PackGuard-Nonce": nonce_str,
        "X-PackGuard-Signature": sig,
        "Content-Type": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)
    return client.post(path, content=body_bytes, headers=headers)


# ---------------------------------------------------------------------------
# 1. Abuse tests
# ---------------------------------------------------------------------------

def test_link_code_guessing_triggers_lockout(client, auth_headers):
    """Repeated wrong user_code attempts must trigger temporary lockout (429)."""
    client.post("/v1/link/start", json={"hostname": "guess-host", "os": "Linux"})
    statuses = []
    for _ in range(6):
        r = client.post("/v1/link/confirm", json={"user_code": "000000"}, headers=auth_headers)
        statuses.append(r.status_code)
    assert 429 in statuses


def test_device_code_reuse_after_poll_rejected(client, auth_headers):
    """Polling a device_code a second time must never return the agent_token again."""
    device_code, _, token, _, _ = _link_ed25519_agent(client, auth_headers)
    assert token.startswith("pg_live_")
    second = client.get(f"/v1/link/poll?device_code={device_code}").json()
    assert second.get("agent_token") is None


def test_expired_link_code_cannot_confirm(client, auth_headers):
    """Expired link requests must be rejected on confirm and poll."""
    start = client.post("/v1/link/start", json={"hostname": "exp-host", "os": "Linux"}).json()
    from app.services.firebase_service import _MEMORY
    from app.core.security import hash_token

    dhash = hash_token(start["device_code"])
    _MEMORY["link_requests"][dhash]["expiresAt"] = (
        datetime.now(timezone.utc) - timedelta(minutes=5)
    )

    confirm = client.post(
        "/v1/link/confirm",
        json={"user_code": start["user_code"]},
        headers=auth_headers,
    )
    assert confirm.status_code in (400, 404, 410)
    poll = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()
    assert poll["status"] in ("expired", "not_found")
    assert poll.get("agent_token") is None


def test_revoked_token_and_token_theft_after_revoke(client, auth_headers):
    """Revoking an agent immediately invalidates its bearer token and signed key."""
    _, agent_id, agent_token, seed, key_id = _link_ed25519_agent(client, auth_headers)

    rev = client.delete(f"/v1/agents/{agent_id}", headers=auth_headers)
    assert rev.status_code == 200

    # Stolen bearer token rejected
    r_bearer = client.get(
        "/v1/sessions/current",
        headers={"Authorization": f"Bearer {agent_token}"},
    )
    assert r_bearer.status_code == 401

    # Stolen signing key rejected
    r_signed = _signed_post(
        client,
        "/v1/decisions/batch",
        {"requested": ["six"], "items": []},
        seed,
        key_id,
    )
    assert r_signed.status_code == 401


def test_replayed_signed_request_rejected(client, auth_headers, monkeypatch):
    """Reusing the same X-PackGuard-Nonce must be rejected with 401."""
    settings = get_settings()
    monkeypatch.setattr(settings, "session_required", False)
    _, _, _, seed, key_id = _link_ed25519_agent(client, auth_headers)

    fixed_nonce = secrets.token_urlsafe(12)
    r1 = _signed_post(client, "/v1/decisions/batch", {"requested": [], "items": []}, seed, key_id, nonce=fixed_nonce)
    assert r1.status_code == 200

    r2 = _signed_post(client, "/v1/decisions/batch", {"requested": [], "items": []}, seed, key_id, nonce=fixed_nonce)
    assert r2.status_code == 401


def test_jwt_tampering_and_alg_none_rejected():
    """Tampered JWT payloads/signatures and alg=none tokens must fail verification."""
    secret = "a-very-strong-test-secret-over-32-chars-long"
    test_settings = Settings(session_jwt_secret=secret)
    now = datetime.now(timezone.utc)
    tok, pk_b64 = create_session_jwt(
        session_id="s1",
        agent_id="a1",
        uid="u1",
        started_at=now,
        expires_at=now + timedelta(minutes=10),
        settings=test_settings,
    )
    assert verify_session_jwt(tok, pk_b64)["uid"] == "u1"

    # Tamper payload
    h, p, s = tok.split(".")
    tampered = f"{h}.{b64u_encode(b'{\"uid\":\"attacker\",\"agent_id\":\"a1\"}')}.{s}"
    with pytest.raises(SessionJWTError):
        verify_session_jwt(tampered, pk_b64)

    # alg=none attack
    none_hdr = b64u_encode(b'{"alg":"none","typ":"JWT"}')
    alg_none = f"{none_hdr}.{p}."
    with pytest.raises(SessionJWTError):
        verify_session_jwt(alg_none, pk_b64)


def test_session_token_used_by_different_agent_rejected(client, auth_headers, monkeypatch):
    """Agent B presenting Agent A's session JWT must be rejected (401/403)."""
    settings = get_settings()
    monkeypatch.setattr(settings, "session_required", True)
    monkeypatch.setattr(settings, "session_jwt_secret", "super-strong-test-secret-at-least-32-characters")

    _, agent_a, _, _, _ = _link_ed25519_agent(client, auth_headers, hostname="agent-a")
    _, agent_b, _, seed_b, key_b = _link_ed25519_agent(client, auth_headers, hostname="agent-b")

    sess_resp = client.post(
        "/v1/sessions",
        json={"agent_id": agent_a, "duration_minutes": 30},
        headers=auth_headers,
    )
    assert sess_resp.status_code == 201
    token_a = sess_resp.json()["token"]

    r = _signed_post(
        client,
        "/v1/decisions/batch",
        {"requested": [], "items": []},
        seed_b,
        key_b,
        extra_headers={"X-PackGuard-Session": token_a},
    )
    assert r.status_code in (401, 403)


def test_approval_bound_to_sha256_does_not_approve_different_sha256(client, auth_headers, monkeypatch):
    """Approving package X at sha_1 must NOT approve package X at a different sha_2."""
    settings = get_settings()
    monkeypatch.setattr(settings, "session_required", False)
    monkeypatch.setattr(settings, "policy_mode", "approval")
    _, _, _, seed, key_id = _link_ed25519_agent(client, auth_headers)

    from app.services.firebase_service import _MEMORY

    _MEMORY["scan_cache"]["sha_v1_cleanish"] = {
        "packageName": "borderline-pkg",
        "version": "1.0.0",
        "riskScore": 35.0,
        "riskLabel": "suspicious",
        "findings": [],
        "reasons": ["Medium risk"],
        "hardRuleTriggered": None,
        "scanId": "scan-sha1",
    }
    _MEMORY["scan_cache"]["sha_v2_trojan"] = {
        "packageName": "borderline-pkg",
        "version": "1.0.0",
        "riskScore": 35.0,
        "riskLabel": "suspicious",
        "findings": [],
        "reasons": ["Medium risk"],
        "hardRuleTriggered": None,
        "scanId": "scan-sha2",
    }

    r1 = _signed_post(
        client,
        "/v1/decisions/batch",
        {
            "requested": ["borderline-pkg"],
            "items": [{"name": "borderline-pkg", "version": "1.0.0", "sha256": "sha_v1_cleanish", "filename": "b.whl"}],
        },
        seed,
        key_id,
    )
    assert r1.status_code == 200
    assert r1.json()["verdict"] == "PENDING_APPROVAL"
    approval_id = r1.json()["items"][0]["approval_id"]

    # User approves sha_v1_cleanish
    resp = client.post(
        f"/v1/approvals/{approval_id}",
        json={"decision": "approve"},
        headers=auth_headers,
    )
    assert resp.status_code == 200

    # Agent retries with DIFFERENT sha256 -> must still require approval, NOT reuse sha_v1 approval
    r2 = _signed_post(
        client,
        "/v1/decisions/batch",
        {
            "requested": ["borderline-pkg"],
            "items": [{"name": "borderline-pkg", "version": "1.0.0", "sha256": "sha_v2_trojan", "filename": "b.whl"}],
        },
        seed,
        key_id,
    )
    assert r2.status_code == 200
    assert r2.json()["verdict"] != "ALLOW"


# ---------------------------------------------------------------------------
# 2. Archive safety tests
# ---------------------------------------------------------------------------

def test_archive_blocks_zip_slip(tmp_path):
    zpath = tmp_path / "slip.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("../../outside.py", "print('pwned')\n")
    with pytest.raises(UnsafeArchiveError, match="zip-slip"):
        safe_extract_archive(str(zpath), str(tmp_path / "out"))


def test_archive_blocks_symlinks(tmp_path):
    zpath = tmp_path / "symlink.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        info = zipfile.ZipInfo("evil_link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(UnsafeArchiveError, match="symlink"):
        safe_extract_archive(str(zpath), str(tmp_path / "out"))

    tpath = tmp_path / "symlink.tar.gz"
    with tarfile.open(tpath, "w:gz") as tf:
        ti = tarfile.TarInfo("evil_tar_link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    with pytest.raises(UnsafeArchiveError, match="symlink"):
        safe_extract_archive(str(tpath), str(tmp_path / "out_tar"))


def test_archive_blocks_nested_depth(tmp_path):
    inner = tmp_path / "inner.zip"
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("a.py", "x = 1\n")

    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as zf:
        zf.write(inner, "inner.zip")

    with pytest.raises(UnsafeArchiveError, match="depth"):
        safe_extract_archive(str(outer), str(tmp_path / "out"), unpack_nested=True, max_depth=0)


def test_archive_blocks_decompression_bomb_and_huge_file(tmp_path):
    bomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.txt", b"A" * (2 * 1024 * 1024))
    with pytest.raises(UnsafeArchiveError, match="bomb|large|limit"):
        safe_extract_archive(
            str(bomb),
            str(tmp_path / "out_bomb"),
            max_compression_ratio=10.0,
        )

    huge = tmp_path / "huge.zip"
    with zipfile.ZipFile(huge, "w") as zf:
        zf.writestr("big.bin", b"x" * 2048)
    with pytest.raises(UnsafeArchiveError, match="too large"):
        safe_extract_archive(str(huge), str(tmp_path / "out_huge"), max_file_bytes=512)


def test_archive_blocks_many_files_and_timeout(tmp_path):
    many = tmp_path / "many.zip"
    with zipfile.ZipFile(many, "w") as zf:
        for i in range(15):
            zf.writestr(f"f_{i}.py", "x = 1\n")
    with pytest.raises(UnsafeArchiveError, match="file count"):
        safe_extract_archive(str(many), str(tmp_path / "out_many"), max_files=10)

    with pytest.raises(UnsafeArchiveError, match="time limit"):
        safe_extract_archive(str(many), str(tmp_path / "out_time"), max_seconds=0.0)


# ---------------------------------------------------------------------------
# 3. Production safety checks, request size limits, and log redaction
# ---------------------------------------------------------------------------

def test_production_startup_checks():
    strong_secret = "x" * 10 + "y" * 10 + "z" * 10 + "123456"
    # Dev bypass forbidden in production
    with pytest.raises(ValueError, match="ALLOW_DEV_AUTH_BYPASS"):
        validate_security_config(
            Settings(
                environment="production",
                allow_dev_auth_bypass=True,
                cors_allowed_origins="https://app.packguard.dev",
                session_jwt_secret=strong_secret,
            )
        )

    # Wildcard CORS forbidden in production
    with pytest.raises(ValueError, match="CORS_ALLOWED_ORIGINS"):
        validate_security_config(
            Settings(
                environment="production",
                allow_dev_auth_bypass=False,
                cors_allowed_origins="*",
                session_jwt_secret=strong_secret,
            )
        )

    # Weak/placeholder secret forbidden in production
    with pytest.raises(ValueError, match="SESSION_JWT_SECRET"):
        validate_security_config(
            Settings(
                environment="production",
                allow_dev_auth_bypass=False,
                cors_allowed_origins="https://app.packguard.dev",
                session_jwt_secret="change-me",
            )
        )

    # Valid production config passes
    validate_security_config(
        Settings(
            environment="production",
            allow_dev_auth_bypass=False,
            cors_allowed_origins="https://app.packguard.dev",
            session_jwt_secret=strong_secret,
        )
    )


def test_request_body_size_limit_returns_413(client, auth_headers, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "max_request_body_bytes", 128)
    big_payload = {"hostname": "a" * 512, "os": "Linux"}
    r = client.post("/v1/link/start", json=big_payload)
    assert r.status_code == 413


def test_log_redaction_strips_tokens_and_secrets():
    raw = "Authorization: Bearer pg_live_abc123 token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig123456 session_jwt_secret=supersecret"
    scrubbed = redact_secrets(raw)
    assert "pg_live_abc123" not in scrubbed
    assert "eyJhbGciOi" not in scrubbed
    assert "supersecret" not in scrubbed


def test_rate_limit_enforced_on_link_start(client):
    """Unauthenticated /v1/link/start must return 429 after exceeding 10/minute."""
    statuses = [
        client.post("/v1/link/start", json={"hostname": f"h-{i}", "os": "Linux"}).status_code
        for i in range(12)
    ]
    assert 429 in statuses
