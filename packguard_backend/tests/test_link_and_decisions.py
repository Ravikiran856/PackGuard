"""Unit and integration tests for laptop-to-phone linking and install decision gate."""

import pytest


def test_link_start_and_poll_pending(client):
    """Link start returns device_code and user_code; poll returns pending."""
    start_resp = client.post("/v1/link/start", json={"hostname": "dev-macbook", "os": "Darwin"})
    assert start_resp.status_code == 200
    data = start_resp.json()
    assert "device_code" in data
    assert "user_code" in data
    assert "-" in data["user_code"]  # Format XXX-XXX
    assert data["expires_in"] == 600
    assert data["interval"] == 2

    device_code = data["device_code"]

    poll_resp = client.get(f"/v1/link/poll?device_code={device_code}")
    assert poll_resp.status_code == 200
    poll_data = poll_resp.json()
    assert poll_data["status"] == "pending"
    assert poll_data["agent_token"] is None


def test_link_confirm_and_single_use_token(client, auth_headers):
    """User confirms code; poll receives token once; agent appears in list."""
    # 1. Laptop starts
    start_resp = client.post("/v1/link/start", json={"hostname": "thinkpad-x1", "os": "Linux"})
    data = start_resp.json()
    device_code = data["device_code"]
    user_code = data["user_code"]

    # 2. Phone confirms code
    confirm_resp = client.post(
        "/v1/link/confirm",
        json={"user_code": user_code},
        headers=auth_headers,
    )
    assert confirm_resp.status_code == 200
    confirm_data = confirm_resp.json()
    assert confirm_data["status"] == "approved"
    agent_id = confirm_data["agent_id"]

    # 3. Laptop polls and gets token exactly once
    poll_1 = client.get(f"/v1/link/poll?device_code={device_code}")
    assert poll_1.status_code == 200
    p1_data = poll_1.json()
    assert p1_data["status"] == "approved"
    token = p1_data["agent_token"]
    assert token is not None
    assert token.startswith("pg_live_")

    # Second poll must NOT return the token again (single use)
    poll_2 = client.get(f"/v1/link/poll?device_code={device_code}")
    assert poll_2.status_code == 200
    assert poll_2.json()["agent_token"] is None

    # 4. Check agent appears in phone's list
    agents_resp = client.get("/v1/agents", headers=auth_headers)
    assert agents_resp.status_code == 200
    agents = agents_resp.json()["agents"]
    assert any(a["agent_id"] == agent_id and a["hostname"] == "thinkpad-x1" for a in agents)


def test_link_confirm_wrong_code_and_lockout(client, auth_headers):
    """Wrong codes increment attempt counter; 5th wrong code triggers lockout."""
    for i in range(4):
        resp = client.post(
            "/v1/link/confirm",
            json={"user_code": f"000-00{i}"},
            headers=auth_headers,
        )
        assert resp.status_code == 400

    # 5th attempt locks out
    resp_5 = client.post(
        "/v1/link/confirm",
        json={"user_code": "000-005"},
        headers=auth_headers,
    )
    assert resp_5.status_code in (400, 429)

    # Subsequent attempt is locked out (429)
    resp_locked = client.post(
        "/v1/link/confirm",
        json={"user_code": "999-999"},
        headers=auth_headers,
    )
    assert resp_locked.status_code == 429
    assert "locked out" in resp_locked.json()["detail"].lower()


def test_agent_revocation(client, auth_headers):
    """Revoking an agent immediately invalidates its token."""
    # Start and confirm linking
    start = client.post("/v1/link/start", json={"hostname": "mac-mini", "os": "Darwin"}).json()
    client.post("/v1/link/confirm", json={"user_code": start["user_code"]}, headers=auth_headers)
    poll = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()
    token = poll["agent_token"]
    agent_headers = {"Authorization": f"Bearer {token}"}

    # Verify agent token works on /v1/decisions/batch
    decision_payload = {
        "requested": ["six"],
        "items": [
            {
                "name": "six",
                "version": "1.16.0",
                "sha256": "fakehash123",
                "filename": "six-1.16.0-py2.py3-none-any.whl",
                "needs_build": False,
                "parent": "six",
            }
        ],
    }
    # Pre-populate cache so PyPI is not called
    from app.services.firebase_service import _MEMORY
    _MEMORY["scan_cache"]["fakehash123"] = {
        "packageName": "six",
        "version": "1.16.0",
        "riskScore": 5.0,
        "riskLabel": "safe",
        "findings": [],
        "reasons": ["Clean package"],
        "hardRuleTriggered": None,
        "scanId": "scan-123",
    }

    res = client.post("/v1/decisions/batch", json=decision_payload, headers=agent_headers)
    assert res.status_code == 200
    assert res.json()["verdict"] == "ALLOW"

    # Revoke agent via phone
    agents = client.get("/v1/agents", headers=auth_headers).json()["agents"]
    agent_id = next(a["agent_id"] for a in agents if a["hostname"] == "mac-mini")
    rev = client.delete(f"/v1/agents/{agent_id}", headers=auth_headers)
    assert rev.status_code == 200

    # Token must now be rejected
    res_after = client.post("/v1/decisions/batch", json=decision_payload, headers=agent_headers)
    assert res_after.status_code == 401
    assert "revoked" in res_after.json()["detail"].lower()


def test_decision_batch_policy_threshold(client, auth_headers):
    """
    Items with score < 20 are ALLOW; items >= 20 are BLOCK.
    One bad item blocks the entire install.
    """
    start = client.post("/v1/link/start", json={"hostname": "laptop-policy", "os": "Linux"}).json()
    client.post("/v1/link/confirm", json={"user_code": start["user_code"]}, headers=auth_headers)
    token = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()["agent_token"]
    headers = {"Authorization": f"Bearer {token}"}

    from app.services.firebase_service import _MEMORY
    # Clean package: score 14 < 20
    _MEMORY["scan_cache"]["hash_clean"] = {
        "packageName": "safe-pkg",
        "version": "1.0",
        "riskScore": 14.0,
        "riskLabel": "safe",
        "findings": [],
        "reasons": ["Safe package"],
        "hardRuleTriggered": None,
        "scanId": "scan-clean",
    }
    # Suspicious package: score 25 >= 20
    _MEMORY["scan_cache"]["hash_suspicious"] = {
        "packageName": "suspicious-pkg",
        "version": "2.0",
        "riskScore": 25.0,
        "riskLabel": "suspicious",
        "findings": [{"category": "Network", "title": "Socket usage", "file_path": "net.py", "line_number": 10}],
        "reasons": ["Outbound network socket calls"],
        "hardRuleTriggered": None,
        "scanId": "scan-suspicious",
    }

    # Test 1: Clean package alone -> ALLOW
    res1 = client.post(
        "/v1/decisions/batch",
        json={
            "requested": ["safe-pkg"],
            "items": [{"name": "safe-pkg", "version": "1.0", "sha256": "hash_clean", "filename": "safe.whl"}],
        },
        headers=headers,
    )
    assert res1.status_code == 200
    assert res1.json()["verdict"] == "ALLOW"
    assert res1.json()["highest_risk"] == 14.0

    # Test 2: Batch containing one suspicious package -> entire batch is BLOCKED
    res2 = client.post(
        "/v1/decisions/batch",
        json={
            "requested": ["safe-pkg"],
            "items": [
                {"name": "safe-pkg", "version": "1.0", "sha256": "hash_clean", "filename": "safe.whl"},
                {"name": "suspicious-pkg", "version": "2.0", "sha256": "hash_suspicious", "filename": "susp.whl"},
            ],
        },
        headers=headers,
    )
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["verdict"] == "BLOCK"
    assert data2["highest_risk"] == 25.0
    items = {it["name"]: it["verdict"] for it in data2["items"]}
    assert items["safe-pkg"] == "ALLOW"
    assert items["suspicious-pkg"] == "BLOCK"


def test_decision_hard_rules_malware_and_typosquat(client, auth_headers):
    """Hard rules trigger BLOCK even if base score was low."""
    start = client.post("/v1/link/start", json={"hostname": "laptop-rules", "os": "Linux"}).json()
    client.post("/v1/link/confirm", json={"user_code": start["user_code"]}, headers=auth_headers)
    token = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()["agent_token"]
    headers = {"Authorization": f"Bearer {token}"}

    from app.services.firebase_service import _MEMORY
    # Item with OSV MAL-* malware advisory
    _MEMORY["scan_cache"]["hash_malware"] = {
        "packageName": "evil-lib",
        "version": "1.0",
        "riskScore": 10.0,
        "riskLabel": "safe",
        "findings": [],
        "reasons": ["Malware advisory present"],
        "hardRuleTriggered": "Known malicious package advisory (MAL-2024-001)",
        "scanId": "scan-mal",
    }

    res = client.post(
        "/v1/decisions/batch",
        json={
            "requested": ["evil-lib"],
            "items": [{"name": "evil-lib", "version": "1.0", "sha256": "hash_malware", "filename": "evil.whl"}],
        },
        headers=headers,
    )
    assert res.status_code == 200
    assert res.json()["verdict"] == "BLOCK"
    assert "malicious" in res.json()["items"][0]["hard_rule_triggered"].lower()


def test_installs_history_and_detail(client, auth_headers):
    """Decisions are recorded and can be queried via /v1/installs and /v1/installs/{id}."""
    start = client.post("/v1/link/start", json={"hostname": "audited-laptop", "os": "Windows"}).json()
    client.post("/v1/link/confirm", json={"user_code": start["user_code"]}, headers=auth_headers)
    token = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()["agent_token"]

    from app.services.firebase_service import _MEMORY
    _MEMORY["scan_cache"]["audit_hash"] = {
        "packageName": "audit-pkg",
        "version": "1.0",
        "riskScore": 8.0,
        "riskLabel": "safe",
        "findings": [],
        "reasons": ["Audited clean"],
        "hardRuleTriggered": None,
        "scanId": "scan-audit",
    }

    batch_resp = client.post(
        "/v1/decisions/batch",
        json={
            "requested": ["audit-pkg"],
            "items": [{"name": "audit-pkg", "version": "1.0", "sha256": "audit_hash", "filename": "audit.whl"}],
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    install_id = batch_resp.json()["install_id"]

    # Query history on phone
    hist = client.get("/v1/installs", headers=auth_headers)
    assert hist.status_code == 200
    items = hist.json()["items"]
    assert any(it["install_id"] == install_id and it["hostname"] == "audited-laptop" for it in items)

    # Query detail on phone
    detail = client.get(f"/v1/installs/{install_id}", headers=auth_headers)
    assert detail.status_code == 200
    d_data = detail.json()
    assert d_data["install_id"] == install_id
    assert d_data["verdict"] == "ALLOW"
    assert len(d_data["items"]) == 1
    assert d_data["items"][0]["name"] == "audit-pkg"


def test_uncached_cli_scan_creates_scan_doc_and_appears_in_mobile_history(client, auth_headers, monkeypatch):
    """Uncached CLI decision scan creates the parent scan doc before complete_scan and appears in /api/v1/scan/history."""
    import tempfile
    from unittest.mock import AsyncMock
    from app.services.pypi_client import DownloadedPackage, PackageMetadata
    from app.services.scan_service import PackageAnalysisResult
    from app.services.static_analysis.predict import PredictionResult

    start = client.post("/v1/link/start", json={"hostname": "cli-laptop", "os": "Windows"}).json()
    client.post("/v1/link/confirm", json={"user_code": start["user_code"]}, headers=auth_headers)
    token = client.get(f"/v1/link/poll?device_code={start['device_code']}").json()["agent_token"]

    temp_dir = tempfile.mkdtemp(prefix="pg_test_cli_scan_")
    fake_dl = DownloadedPackage(
        metadata=PackageMetadata(name="cli-scanned-pkg", version="1.2.3", requires_dist=[]),
        extract_dir=temp_dir,
        temp_root=temp_dir,
    )
    fake_analysis = PackageAnalysisResult(
        package_name="cli-scanned-pkg",
        package_version="1.2.3",
        prediction=PredictionResult(
            risk_score=12.0,
            risk_label="safe",
            explanation=["Verified clean"],
            findings=[],
        ),
        features={},
        known_vulnerabilities=[],
        cve_lookup_status="ok",
        slopsquat_analysis={"isPossibleSlopsquat": False, "confidence": 0, "reason": "", "detectionMethod": "heuristic_proxy"},
        dependencies=[],
        typosquat_score=0.0,
        typosquat_nearest_match=None,
    )

    from app.services.scan_service import ScanService
    monkeypatch.setattr(ScanService, "analyze_package", AsyncMock(return_value=(fake_analysis, fake_dl)))

    batch_resp = client.post(
        "/v1/decisions/batch",
        json={
            "requested": ["cli-scanned-pkg"],
            "items": [{"name": "cli-scanned-pkg", "version": "1.2.3", "sha256": "uncached_sha_1", "filename": "cli_scanned_pkg-1.2.3-py3-none-any.whl"}],
        },
        headers={"Authorization": f"Bearer {token}"},
    )
    assert batch_resp.status_code == 200
    assert batch_resp.json()["verdict"] == "ALLOW"

    # Mobile app fetches scan history from GET /api/v1/scan/history
    hist_resp = client.get("/api/v1/scan/history", headers=auth_headers)
    assert hist_resp.status_code == 200
    items = hist_resp.json()["items"]
    matching = [i for i in items if i.get("inputPackageName") == "cli-scanned-pkg"]
    assert len(matching) == 1
    assert matching[0]["type"] == "cli_install"
    assert matching[0]["overallRiskLevel"] == "safe"
    assert matching[0]["overallRiskScore"] == 12.0
