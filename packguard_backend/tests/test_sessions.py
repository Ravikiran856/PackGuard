"""Tests for Phase 2 Step (b): time-boxed phone-to-laptop sessions & kill switch."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import secrets
import uuid

import pytest

from app.core.config import get_settings
from app.core.jwt_tokens import (
    SessionJWTError,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    verify_session_jwt,
)
from app.core.security import hash_token
from app.deps import get_firebase_service


def _link_test_agent(client, auth_headers, hostname="laptop-sess", os_name="Linux"):
    """Register a test agent directly for session tests without hitting /v1/link/start rate limit."""
    firebase = get_firebase_service()
    agent_id = str(uuid.uuid4())
    raw_token = f"pg_live_{secrets.token_urlsafe(24)}"
    token_hash = hash_token(raw_token)
    asyncio.run(
        firebase.create_agent(
            agent_id=agent_id,
            uid="pytest-user",
            hostname=hostname,
            os_name=os_name,
            token_hash=token_hash,
        )
    )
    return agent_id, raw_token


def test_rfc8032_ed25519_test_vector():
    """Verify our pure-Python Ed25519 matches official RFC 8032 Vector 1."""
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    expected_pk = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    expected_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_public_key(seed) == expected_pk
    assert ed25519_sign(seed, b"") == expected_sig
    assert ed25519_verify(expected_pk, b"", expected_sig) is True
    assert ed25519_verify(expected_pk, b"tampered", expected_sig) is False


def test_session_start_current_and_jwt_binding(client, auth_headers):
    """Phone starts session -> creates Firestore record & signed JWT bound to agent_id."""
    agent_id_1, agent_token_1 = _link_test_agent(client, auth_headers, "laptop-1")
    agent_id_2, agent_token_2 = _link_test_agent(client, auth_headers, "laptop-2")

    # Start session for agent 1
    resp = client.post(
        "/v1/sessions",
        json={"agent_id": agent_id_1, "duration": "1h"},
        headers=auth_headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    session_id = data["session_id"]
    token = data["token"]
    verify_key = data["verify_key"]
    assert data["agent_id"] == agent_id_1
    assert data["status"] == "active"
    assert len(token.split(".")) == 3

    # Verify JWT locally for agent_id_1 succeeds, but fails for agent_id_2
    claims = verify_session_jwt(token, verify_key, expected_agent_id=agent_id_1)
    assert claims["session_id"] == session_id
    assert claims["agent_id"] == agent_id_1
    assert "exp" in claims

    with pytest.raises(SessionJWTError, match="different agent_id"):
        verify_session_jwt(token, verify_key, expected_agent_id=agent_id_2)

    # Check Firestore/memory sessions collection schema fields
    from app.services.firebase_service import _MEMORY

    stored = _MEMORY["sessions"][session_id]
    for field in ("session_id", "agent_id", "uid", "started_at", "expires_at", "ended_at", "ended_by"):
        assert field in stored
    assert stored["ended_at"] is None
    assert stored["ended_by"] is None

    # Agent 1 sees active current session; Agent 2 does NOT
    cur1 = client.get(
        "/v1/sessions/current", headers={"Authorization": f"Bearer {agent_token_1}"}
    ).json()
    assert cur1["active"] is True
    assert cur1["token"] == token
    assert cur1["expires_at"] is not None

    cur2 = client.get(
        "/v1/sessions/current", headers={"Authorization": f"Bearer {agent_token_2}"}
    ).json()
    assert cur2["active"] is False
    assert cur2["token"] is None


def test_session_max_duration_config(client, auth_headers, monkeypatch):
    """Requested duration exceeding configured SESSION_MAX_DURATION_SECONDS is rejected."""
    agent_id, _ = _link_test_agent(client, auth_headers)
    settings = get_settings()
    monkeypatch.setattr(settings, "session_max_duration_seconds", 3600)

    # 1h allowed
    ok = client.post(
        "/v1/sessions",
        json={"agent_id": agent_id, "duration": "1h"},
        headers=auth_headers,
    )
    assert ok.status_code == 201

    # 4h rejected
    bad = client.post(
        "/v1/sessions",
        json={"agent_id": agent_id, "duration": "4h"},
        headers=auth_headers,
    )
    assert bad.status_code == 400
    assert "max allowed" in bad.json()["detail"].lower()


def test_session_required_gate_expiry_and_kill_switch(client, auth_headers, monkeypatch):
    """
    With SESSION_REQUIRED=true:
    - No active session -> 403 SESSION_REQUIRED on /v1/decisions/batch
    - Active session -> 200 ALLOW
    - Bound check: wrong agent's session JWT rejected
    - Kill switch -> immediate 403 SESSION_REQUIRED & emits session_ended
    - Expired session -> immediate 403 SESSION_REQUIRED
    """
    settings = get_settings()
    monkeypatch.setattr(settings, "session_required", True)
    monkeypatch.setattr(settings, "session_jwt_secret", secrets.token_urlsafe(48))

    agent_id_1, token_1 = _link_test_agent(client, auth_headers, "laptop-primary")
    _, token_2 = _link_test_agent(client, auth_headers, "laptop-other")

    from app.services.firebase_service import _MEMORY

    _MEMORY["scan_cache"]["safe_sess_hash"] = {
        "packageName": "six",
        "version": "1.16.0",
        "riskScore": 5.0,
        "riskLabel": "safe",
        "findings": [],
        "reasons": ["Clean"],
        "hardRuleTriggered": None,
        "scanId": "scan-sess-1",
    }
    batch_body = {
        "requested": ["six"],
        "items": [{"name": "six", "version": "1.16.0", "sha256": "safe_sess_hash", "filename": "six.whl"}],
    }

    # 1. No session -> rejected with code SESSION_REQUIRED
    no_sess = client.post(
        "/v1/decisions/batch",
        json=batch_body,
        headers={"Authorization": f"Bearer {token_1}"},
    )
    assert no_sess.status_code == 403
    assert no_sess.json()["detail"]["code"] == "SESSION_REQUIRED"

    # 2. Start session -> batch allowed
    sess = client.post(
        "/v1/sessions",
        json={"agent_id": agent_id_1, "duration": "30m"},
        headers=auth_headers,
    ).json()
    session_id = sess["session_id"]
    sess_jwt = sess["token"]

    allowed = client.post(
        "/v1/decisions/batch",
        json=batch_body,
        headers={
            "Authorization": f"Bearer {token_1}",
            "X-PackGuard-Session": sess_jwt,
        },
    )
    assert allowed.status_code == 200
    assert allowed.json()["verdict"] == "ALLOW"

    # 3. Stolen session JWT bound to agent_1 presented by agent_2 -> rejected
    stolen = client.post(
        "/v1/decisions/batch",
        json=batch_body,
        headers={
            "Authorization": f"Bearer {token_2}",
            "X-PackGuard-Session": sess_jwt,
        },
    )
    assert stolen.status_code == 403
    assert stolen.json()["detail"]["code"] == "SESSION_REQUIRED"

    # 4. Kill switch immediately ends session and emits session_ended event
    kill_resp = client.delete(
        f"/v1/sessions/{session_id}?kill_switch=true",
        headers=auth_headers,
    )
    assert kill_resp.status_code == 200
    assert kill_resp.json()["ended_by"] == "kill_switch"

    # Event stream delivers session_started and session_ended
    events_resp = client.get(
        "/v1/agent/events?mode=poll&since=0",
        headers={"Authorization": f"Bearer {token_1}"},
    )
    assert events_resp.status_code == 200
    event_names = [e["event"] for e in events_resp.json()["events"]]
    assert "session_started" in event_names
    assert "session_ended" in event_names

    # Batch immediately blocked again
    after_kill = client.post(
        "/v1/decisions/batch",
        json=batch_body,
        headers={"Authorization": f"Bearer {token_1}"},
    )
    assert after_kill.status_code == 403
    assert after_kill.json()["detail"]["code"] == "SESSION_REQUIRED"

    # 5. Start a new session, simulate expiry -> rejected
    sess2 = client.post(
        "/v1/sessions",
        json={"agent_id": agent_id_1, "duration": "30m"},
        headers=auth_headers,
    ).json()
    _MEMORY["sessions"][sess2["session_id"]]["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=5)

    cur_after_exp = client.get(
        "/v1/sessions/current", headers={"Authorization": f"Bearer {token_1}"}
    ).json()
    assert cur_after_exp["active"] is False

    after_exp = client.post(
        "/v1/decisions/batch",
        json=batch_body,
        headers={"Authorization": f"Bearer {token_1}"},
    )
    assert after_exp.status_code == 403
    assert after_exp.json()["detail"]["code"] == "SESSION_REQUIRED"


def test_agent_events_sse_stream(client, auth_headers):
    """SSE stream /v1/agent/events yields session_started / session_ended formatting."""
    agent_id, agent_token = _link_test_agent(client, auth_headers, "laptop-sse")
    sess = client.post(
        "/v1/sessions",
        json={"agent_id": agent_id, "duration": "30m"},
        headers=auth_headers,
    ).json()
    client.delete(f"/v1/sessions/{sess['session_id']}?kill_switch=true", headers=auth_headers)

    with client.stream(
        "GET",
        "/v1/agent/events?since=0&max_events=2&timeout=0.5",
        headers={"Authorization": f"Bearer {agent_token}"},
    ) as stream_resp:
        assert stream_resp.status_code == 200
        assert "text/event-stream" in stream_resp.headers["content-type"]
        body = "".join(stream_resp.iter_text())
        assert "event: session_started" in body
        assert "event: session_ended" in body
