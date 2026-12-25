"""Tests for Phase 2 Step (c): interactive approval flow, hard-rule guards, FCM & timeout."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import secrets
import time
import uuid

from app.core.config import get_settings
from app.core.security import hash_token
from app.deps import get_firebase_service


def _create_agent(hostname="laptop-appr"):
    firebase = get_firebase_service()
    agent_id = str(uuid.uuid4())
    raw_token = f"pg_live_{secrets.token_urlsafe(24)}"
    asyncio.run(
        firebase.create_agent(
            agent_id=agent_id,
            uid="pytest-user",
            hostname=hostname,
            os_name="Linux",
            token_hash=hash_token(raw_token),
        )
    )
    return agent_id, {"Authorization": f"Bearer {raw_token}"}


def test_approval_score_bands_and_non_approvable_hard_rules(client, auth_headers, monkeypatch):
    """
    POLICY_MODE=approval:
    - 19 -> ALLOW
    - 20..59 -> PENDING_APPROVAL
    - >= 60 / MAL-* / typosquat / sha256 mismatch -> BLOCK and never approvable
    """
    settings = get_settings()
    monkeypatch.setattr(settings, "policy_mode", "approval")
    monkeypatch.setattr(settings, "install_gate_threshold", 20.0)

    _, agent_hdrs = _create_agent()
    from app.services.firebase_service import _MEMORY

    _MEMORY["scan_cache"] = {
        "sha_19": {
            "packageName": "safe-lib",
            "version": "1.0.0",
            "riskScore": 19.0,
            "riskLabel": "safe",
            "findings": [],
            "reasons": ["Under threshold"],
            "hardRuleTriggered": None,
            "scanId": "s19",
        },
        "sha_20": {
            "packageName": "borderline-lib",
            "version": "1.0.0",
            "riskScore": 20.0,
            "riskLabel": "suspicious",
            "findings": [{"category": "Network", "title": "Socket", "file_path": "net.py", "line_number": 4}],
            "reasons": ["Socket call"],
            "hardRuleTriggered": None,
            "scanId": "s20",
        },
        "sha_59": {
            "packageName": "midrisk-lib",
            "version": "2.0.0",
            "riskScore": 59.0,
            "riskLabel": "suspicious",
            "findings": [],
            "reasons": ["Medium risk"],
            "hardRuleTriggered": None,
            "scanId": "s59",
        },
        "sha_60": {
            "packageName": "highrisk-lib",
            "version": "1.0.0",
            "riskScore": 60.0,
            "riskLabel": "high_risk",
            "findings": [],
            "reasons": ["High risk score"],
            "hardRuleTriggered": None,
            "scanId": "s60",
        },
        "sha_mal": {
            "packageName": "mal-lib",
            "version": "1.0.0",
            "riskScore": 12.0,
            "riskLabel": "high_risk",
            "findings": [],
            "reasons": ["OSV MAL advisory"],
            "hardRuleTriggered": "Known malicious package advisory (MAL-2025-123)",
            "scanId": "smal",
        },
        "sha_typo": {
            "packageName": "reqeusts",
            "version": "1.0.0",
            "riskScore": 10.0,
            "riskLabel": "high_risk",
            "findings": [],
            "reasons": ["Typosquat"],
            "hardRuleTriggered": "Typosquatting risk: similar to 'requests'",
            "scanId": "stypo",
        },
        "sha_mismatch": {
            "packageName": "mismatch-lib",
            "version": "1.0.0",
            "riskScore": 10.0,
            "riskLabel": "high_risk",
            "findings": [],
            "reasons": ["Hash mismatch"],
            "hardRuleTriggered": "SHA-256 hash mismatch",
            "scanId": "smis",
        },
    }

    # 19 -> ALLOW
    r19 = client.post(
        "/v1/decisions/batch",
        json={"requested": ["safe-lib"], "items": [{"name": "safe-lib", "version": "1.0.0", "sha256": "sha_19", "filename": "a.whl"}]},
        headers=agent_hdrs,
    )
    assert r19.status_code == 200
    assert r19.json()["verdict"] == "ALLOW"

    # 20 -> PENDING_APPROVAL
    r20 = client.post(
        "/v1/decisions/batch",
        json={"requested": ["borderline-lib"], "items": [{"name": "borderline-lib", "version": "1.0.0", "sha256": "sha_20", "filename": "b.whl", "parent": "my-app"}]},
        headers=agent_hdrs,
    )
    assert r20.status_code == 200
    assert r20.json()["verdict"] == "PENDING_APPROVAL"
    assert len(r20.json()["pending_approval_ids"]) == 1

    # 59 -> PENDING_APPROVAL
    r59 = client.post(
        "/v1/decisions/batch",
        json={"requested": ["midrisk-lib"], "items": [{"name": "midrisk-lib", "version": "2.0.0", "sha256": "sha_59", "filename": "c.whl"}]},
        headers=agent_hdrs,
    )
    assert r59.status_code == 200
    assert r59.json()["verdict"] == "PENDING_APPROVAL"

    # >= 60, MAL-*, typosquat, sha256 mismatch -> BLOCK and NO approval created
    for pkg, sha in [
        ("highrisk-lib", "sha_60"),
        ("mal-lib", "sha_mal"),
        ("reqeusts", "sha_typo"),
        ("mismatch-lib", "sha_mismatch"),
    ]:
        rb = client.post(
            "/v1/decisions/batch",
            json={"requested": [pkg], "items": [{"name": pkg, "version": "1.0.0", "sha256": sha, "filename": f"{pkg}.whl"}]},
            headers=agent_hdrs,
        )
        assert rb.status_code == 200
        assert rb.json()["verdict"] == "BLOCK"
        assert rb.json()["pending_approval_ids"] == []

    # Mixed batch (score 20 + score 60) -> BLOCK overall (never approvable)
    rmix = client.post(
        "/v1/decisions/batch",
        json={
            "requested": ["borderline-lib"],
            "items": [
                {"name": "borderline-lib", "version": "1.0.0", "sha256": "sha_20", "filename": "b.whl"},
                {"name": "highrisk-lib", "version": "1.0.0", "sha256": "sha_60", "filename": "d.whl"},
            ],
        },
        headers=agent_hdrs,
    )
    assert rmix.status_code == 200
    assert rmix.json()["verdict"] == "BLOCK"

    # Attempting to approve a manually forged >=60 approval doc returns 403
    _MEMORY["approvals"]["forged-60"] = {
        "approval_id": "forged-60",
        "install_id": "inst-x",
        "agent_id": "ag-x",
        "uid": "pytest-user",
        "name": "highrisk-lib",
        "version": "1.0.0",
        "sha256": "sha_60",
        "status": "pending",
        "score": 60.0,
        "requested_at": datetime.now(timezone.utc),
        "expires_at": datetime.now(timezone.utc) + timedelta(minutes=2),
    }
    forbid = client.post(
        "/v1/approvals/forged-60",
        json={"decision": "approve"},
        headers=auth_headers,
    )
    assert forbid.status_code == 403


def test_fcm_push_approval_scope_and_decision_ready(client, auth_headers, monkeypatch):
    """
    - FCM token registered via POST /v1/devices/fcm
    - PENDING_APPROVAL dispatches FCM payload
    - Approving emits decision_ready(ALLOW) and scopes approval strictly to name==version+sha256
    """
    settings = get_settings()
    monkeypatch.setattr(settings, "policy_mode", "approval")

    # Register FCM token from phone
    fcm_resp = client.post(
        "/v1/devices/fcm",
        json={"fcm_token": "fcm-test-token-abc", "device_name": "Pixel 8"},
        headers=auth_headers,
    )
    assert fcm_resp.status_code == 200
    assert fcm_resp.json()["token_count"] == 1

    _, agent_hdrs = _create_agent("workstation-1")
    from app.services.firebase_service import _MEMORY

    for sha, ver in [("sha_v1_a", "1.0.0"), ("sha_v1_b", "1.0.0"), ("sha_v2_a", "2.0.0")]:
        _MEMORY["scan_cache"][sha] = {
            "packageName": "scoped-pkg",
            "version": ver,
            "riskScore": 35.0,
            "riskLabel": "suspicious",
            "findings": [{"category": "Process", "title": "subprocess.run", "file_path": "cli.py", "line_number": 22}],
            "reasons": ["Runs subprocess"],
            "hardRuleTriggered": None,
            "scanId": f"scan-{sha}",
        }

    # Trigger PENDING_APPROVAL for scoped-pkg==1.0.0 (sha_v1_a)
    batch = client.post(
        "/v1/decisions/batch",
        json={
            "requested": ["parent-tool"],
            "items": [
                {
                    "name": "scoped-pkg",
                    "version": "1.0.0",
                    "sha256": "sha_v1_a",
                    "filename": "scoped_pkg-1.0.0.whl",
                    "parent": "parent-tool",
                }
            ],
        },
        headers=agent_hdrs,
    ).json()
    assert batch["verdict"] == "PENDING_APPROVAL"
    approval_id = batch["pending_approval_ids"][0]
    install_id = batch["install_id"]

    # Check FCM notification logged with targeted token
    notif_logs = list(_MEMORY["notifications_log"].get("pytest-user", {}).values())
    assert any(
        n.get("type") == "approval_request"
        and n.get("tokens_targeted") == 1
        and n["data"]["approval_id"] == approval_id
        for n in notif_logs
    )

    # Check GET /v1/approvals?status=pending
    pending_list = client.get("/v1/approvals?status=pending", headers=auth_headers).json()["approvals"]
    assert len(pending_list) == 1
    assert pending_list[0]["approval_id"] == approval_id
    assert pending_list[0]["dependency_path"] == ["parent-tool", "scoped-pkg==1.0.0"]

    # Approve via phone
    dec_resp = client.post(
        f"/v1/approvals/{approval_id}",
        json={"decision": "approve"},
        headers=auth_headers,
    )
    assert dec_resp.status_code == 200
    assert dec_resp.json()["status"] == "approved"
    assert dec_resp.json()["overall_verdict"] == "ALLOW"

    # decision_ready event emitted for agent
    events = client.get("/v1/agent/events?mode=poll&since=0", headers=agent_hdrs).json()["events"]
    ready = [e for e in events if e["event"] == "decision_ready" and e["data"]["install_id"] == install_id]
    assert len(ready) == 1
    assert ready[0]["data"]["verdict"] == "ALLOW"

    # Resubmitting EXACT name==version+sha256 now -> ALLOW
    same_again = client.post(
        "/v1/decisions/batch",
        json={"requested": ["scoped-pkg"], "items": [{"name": "scoped-pkg", "version": "1.0.0", "sha256": "sha_v1_a", "filename": "scoped.whl"}]},
        headers=agent_hdrs,
    )
    assert same_again.json()["verdict"] == "ALLOW"

    # Same name & version but DIFFERENT sha256 -> must NOT inherit approval
    diff_sha = client.post(
        "/v1/decisions/batch",
        json={"requested": ["scoped-pkg"], "items": [{"name": "scoped-pkg", "version": "1.0.0", "sha256": "sha_v1_b", "filename": "scoped.whl"}]},
        headers=agent_hdrs,
    )
    assert diff_sha.json()["verdict"] == "PENDING_APPROVAL"

    # Same name but DIFFERENT version -> must NOT inherit approval
    diff_ver = client.post(
        "/v1/decisions/batch",
        json={"requested": ["scoped-pkg"], "items": [{"name": "scoped-pkg", "version": "2.0.0", "sha256": "sha_v2_a", "filename": "scoped2.whl"}]},
        headers=agent_hdrs,
    )
    assert diff_ver.json()["verdict"] == "PENDING_APPROVAL"


def test_approval_timeout_defaults_to_deny(client, auth_headers, monkeypatch):
    """When approval timeout expires without user action, default result is DENY and decision_ready(BLOCK) fires."""
    settings = get_settings()
    monkeypatch.setattr(settings, "policy_mode", "approval")
    monkeypatch.setattr(settings, "approval_timeout_seconds", 1)

    _, agent_hdrs = _create_agent("timeout-laptop")
    from app.services.firebase_service import _MEMORY

    _MEMORY["scan_cache"]["sha_timeout"] = {
        "packageName": "slow-pkg",
        "version": "1.0.0",
        "riskScore": 42.0,
        "riskLabel": "suspicious",
        "findings": [],
        "reasons": ["Medium risk"],
        "hardRuleTriggered": None,
        "scanId": "s-timeout",
    }

    batch = client.post(
        "/v1/decisions/batch",
        json={"requested": ["slow-pkg"], "items": [{"name": "slow-pkg", "version": "1.0.0", "sha256": "sha_timeout", "filename": "slow.whl"}]},
        headers=agent_hdrs,
    ).json()
    assert batch["verdict"] == "PENDING_APPROVAL"
    approval_id = batch["pending_approval_ids"][0]
    install_id = batch["install_id"]

    # Backdate expires_at so timeout triggers cleanly without brittle long sleep
    _MEMORY["approvals"][approval_id]["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=2)

    # Reading pending list triggers expiry -> denied by timeout
    pending = client.get("/v1/approvals?status=pending", headers=auth_headers).json()["approvals"]
    assert pending == []

    detail = client.get(f"/v1/approvals/{approval_id}", headers=auth_headers).json()
    assert detail["status"] == "denied"
    assert detail["decided_by"] == "timeout"

    # Attempting late approve returns 410 Gone
    late = client.post(
        f"/v1/approvals/{approval_id}",
        json={"decision": "approve"},
        headers=auth_headers,
    )
    assert late.status_code == 410

    # Wait briefly to verify async timer worker emits decision_ready(BLOCK)
    time.sleep(1.2)
    events = client.get("/v1/agent/events?mode=poll&since=0", headers=agent_hdrs).json()["events"]
    ready = [e for e in events if e["event"] == "decision_ready" and e["data"]["install_id"] == install_id]
    assert len(ready) >= 1
    assert ready[0]["data"]["verdict"] == "BLOCK"
