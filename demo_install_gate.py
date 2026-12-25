"""
PackGuard Install Gate - End-to-End Demonstration Script.

Simulates the complete Phase 1 flow:
  1. Verify/start backend API (port 8000)
  2. Device pairing (6-digit code flow between Laptop CLI and Phone App)
  3. Safe package install gate (ALLOW, risk < 20)
  4. Malicious package install gate (BLOCK, risk >= 20, pip execution blocked)
  5. Audit log verification via /v1/installs

Usage:
  python demo_install_gate.py
"""

from __future__ import annotations

import os
import sys

# Ensure dev auth bypass is active for demo simulation
os.environ.setdefault("ALLOW_DEV_AUTH_BYPASS", "true")

import time
import threading
from pathlib import Path

# Add project modules to sys.path
BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR / "packguard_backend"))
sys.path.insert(0, str(BASE_DIR / "packguard_agent"))

import requests
import uvicorn

API_BASE = os.getenv("PACKGUARD_API_URL", "http://127.0.0.1:8000")
DEV_AUTH_TOKEN = "dev:demo_analyst:analyst@packguard.dev"
PHONE_AUTH_HEADER = {"Authorization": f"Bearer {DEV_AUTH_TOKEN}"}


def ensure_backend() -> uvicorn.Server | None:
    """Verifies that the backend is running; starts an embedded instance if not."""
    try:
        r = requests.get(f"{API_BASE}/api/v1/health", timeout=1.5)
        if r.status_code == 200:
            print(f"[✓] Backend already listening at {API_BASE}")
            return None
    except Exception:
        pass

    print(f"[*] Backend not detected at {API_BASE}. Launching embedded server...")
    from main import app  # type: ignore

    config = uvicorn.Config(app, host="127.0.0.1", port=8000, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    # Wait up to 15 seconds for startup
    for _ in range(30):
        try:
            r = requests.get(f"{API_BASE}/api/v1/health", timeout=1.0)
            if r.status_code == 200:
                print(f"[✓] Embedded backend ready at {API_BASE}")
                return server
        except Exception:
            time.sleep(0.5)

    raise RuntimeError("Backend failed to start within timeout.")


def run_demo() -> bool:
    print("=" * 72)
    print("      PACKGUARD LAPTOP-TO-PHONE INSTALL GATE: END-TO-END DEMO")
    print("=" * 72)

    passed_steps: list[str] = []
    failed_steps: list[str] = []

    # --------------------------------------------------------------------------
    # STEP 1: Verify Backend Health
    # --------------------------------------------------------------------------
    print("\n--- STEP 1: Health Check ---")
    try:
        r = requests.get(f"{API_BASE}/api/v1/health", timeout=5)
        assert r.status_code == 200, f"Expected 200, got {r.status_code}"
        data = r.json()
        print(f"[PASS] Backend Online: {data}")
        passed_steps.append("1. Backend Health Check")
    except Exception as e:
        print(f"[FAIL] Backend Health Check failed: {e}")
        failed_steps.append("1. Backend Health Check")
        return False

    # --------------------------------------------------------------------------
    # STEP 2: Device Pairing Flow (6-digit user code)
    # --------------------------------------------------------------------------
    print("\n--- STEP 2: Device Pairing Flow ---")
    agent_token = ""
    try:
        # A. Laptop Agent starts linking
        hostname = "demo-macbook"
        client_os = sys.platform
        print(f"[*] Laptop agent initiating pairing: hostname={hostname}, os={client_os}")
        r = requests.post(
            f"{API_BASE}/v1/link/start",
            json={"hostname": hostname, "os": client_os},
            timeout=5,
        )
        assert r.status_code == 200, f"link/start failed: {r.text}"
        start_data = r.json()
        device_code = start_data["device_code"]
        user_code = start_data["user_code"]
        print(f"[✓] Laptop code generated: {user_code} (device_code: {device_code[:8]}...)")

        # B. Phone confirms with user_code (authenticated via Firebase/Dev bypass)
        print(f"[*] Phone app confirming pairing for code: {user_code}")
        r = requests.post(
            f"{API_BASE}/v1/link/confirm",
            headers=PHONE_AUTH_HEADER,
            json={"user_code": user_code},
            timeout=5,
        )
        assert r.status_code == 200, f"link/confirm failed: {r.text}"
        print(f"[✓] Phone confirmed link: {r.json()}")

        # C. Laptop polls for approval and retrieves single-use agent token
        print("[*] Laptop polling /v1/link/poll...")
        r = requests.get(
            f"{API_BASE}/v1/link/poll",
            params={"device_code": device_code},
            timeout=5,
        )
        assert r.status_code == 200, f"link/poll failed: {r.text}"
        poll_data = r.json()
        assert poll_data.get("status") == "approved", f"Expected approved, got {poll_data}"
        agent_token = poll_data["agent_token"]
        assert agent_token.startswith("pg_live_"), "Token missing prefix 'pg_live_'"
        print(f"[PASS] Laptop paired successfully! Received token: {agent_token[:16]}...")
        passed_steps.append("2. Device Pairing Flow")
    except Exception as e:
        print(f"[FAIL] Device pairing failed: {e}")
        failed_steps.append("2. Device Pairing Flow")
        return False

    agent_headers = {"Authorization": f"Bearer {agent_token}"}

    # --------------------------------------------------------------------------
    # STEP 3: Safe Package Evaluation (ALLOW)
    # --------------------------------------------------------------------------
    print("\n--- STEP 3: Safe Package Evaluation (urllib3) ---")
    try:
        safe_req = {
            "requested": ["urllib3"],
            "items": [
                {
                    "name": "urllib3",
                    "version": "2.2.1",
                    "sha256": "450b20ec296a467077128bff42b73080516e71b56ff59a60a02bef2232c4fa9d",
                    "filename": "urllib3-2.2.1-py3-none-any.whl",
                    "needs_build": False,
                    "parent": None,
                }
            ],
            "threshold": 50.0,
        }
        print("[*] Calling /v1/decisions/batch for urllib3 (threshold: 50.0)...")
        r = requests.post(
            f"{API_BASE}/v1/decisions/batch",
            headers=agent_headers,
            json=safe_req,
            timeout=30,
        )
        assert r.status_code == 200, f"decisions/batch failed: {r.text}"
        res = r.json()
        print(f"    Install ID:    {res['install_id']}")
        print(f"    Verdict:       {res['verdict']}")
        print(f"    Highest Risk:  {res['highest_risk']:.1f} / 100")
        print(f"    Threshold:     {res['threshold']:.1f}")
        for item in res.get("items", []):
            print(f"    Item {item['name']} {item['version']}: {item['verdict']} (Score: {item['score']})")
            for reason in item.get("reasons", []):
                print(f"      - {reason}")

        assert res["verdict"] == "ALLOW", f"Expected ALLOW, got {res['verdict']}"
        assert res["highest_risk"] < res["threshold"], f"Expected risk < threshold, got {res['highest_risk']}"
        print(f"[PASS] Safe package correctly evaluated as ALLOW (risk {res['highest_risk']:.1f} < threshold {res['threshold']:.1f})")
        passed_steps.append("3. Safe Package Evaluation (ALLOW)")
    except Exception as e:
        print(f"[FAIL] Safe package test failed: {e}")
        failed_steps.append("3. Safe Package Evaluation (ALLOW)")

    # --------------------------------------------------------------------------
    # STEP 4: Malicious Package Evaluation (BLOCK)
    # --------------------------------------------------------------------------
    print("\n--- STEP 4: Malicious Package Evaluation (malicious-payload-demo) ---")
    try:
        bad_req = {
            "requested": ["malicious-payload-demo"],
            "items": [
                {
                    "name": "malicious-payload-demo",
                    "version": "0.1.0",
                    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "filename": "malicious-payload-demo-0.1.0.tar.gz",
                    "needs_build": True,
                    "parent": None,
                }
            ],
        }
        print("[*] Calling /v1/decisions/batch for malicious-payload-demo...")
        r = requests.post(
            f"{API_BASE}/v1/decisions/batch",
            headers=agent_headers,
            json=bad_req,
            timeout=30,
        )
        assert r.status_code == 200, f"decisions/batch failed: {r.text}"
        res = r.json()
        print(f"    Install ID:    {res['install_id']}")
        print(f"    Verdict:       {res['verdict']}")
        print(f"    Highest Risk:  {res['highest_risk']:.1f} / 100")
        print(f"    Threshold:     {res['threshold']:.1f}")
        for item in res.get("items", []):
            print(f"    Item {item['name']} {item['version']}: {item['verdict']} (Score: {item['score']})")
            for reason in item.get("reasons", []):
                print(f"      - {reason}")
        for item in res.get("items", []):
            print(f"    Item {item['name']} {item['version']}: {item['verdict']} (Score: {item['score']})")
            for reason in item.get("reasons", []):
                print(f"      - {reason}")

        assert res["verdict"] == "BLOCK", f"Expected BLOCK, got {res['verdict']}"
        assert res["highest_risk"] >= 20.0, f"Expected risk >= 20.0, got {res['highest_risk']}"
        print("[PASS] Malicious package correctly evaluated as BLOCK (pip installation intercepted)")
        passed_steps.append("4. Malicious Package Evaluation (BLOCK)")
    except Exception as e:
        print(f"[FAIL] Malicious package test failed: {e}")
        failed_steps.append("4. Malicious Package Evaluation (BLOCK)")

    # --------------------------------------------------------------------------
    # STEP 5: Audit Log Verification (/v1/installs)
    # --------------------------------------------------------------------------
    print("\n--- STEP 5: Audit Log Verification via Phone / Web UI ---")
    try:
        print("[*] Fetching audit log from /v1/installs (phone auth)...")
        r = requests.get(
            f"{API_BASE}/v1/installs",
            headers=PHONE_AUTH_HEADER,
            params={"limit": 5},
            timeout=5,
        )
        assert r.status_code == 200, f"installs list failed: {r.text}"
        data = r.json()
        items = data.get("items", [])
        assert len(items) >= 2, f"Expected at least 2 audit records, found {len(items)}"

        # Find the blocked record
        blocked_item = next((it for it in items if not it.get("allowed", it.get("verdict") == "ALLOW")), None)
        assert blocked_item is not None, "Blocked audit record not found in /v1/installs"
        install_id = blocked_item.get("install_id") or blocked_item.get("id")
        packages = blocked_item.get("requested") or blocked_item.get("requested_packages", [])
        score = blocked_item.get("highest_risk", blocked_item.get("overall_score", 0))

        print(f"[✓] Blocked record verified in log:")
        print(f"    Audit ID:    {install_id}")
        print(f"    Hostname:    {blocked_item.get('hostname')}")
        print(f"    Packages:    {packages}")
        print(f"    Score:       {score}")
        print(f"    Verdict:     {blocked_item.get('verdict')}")

        # Fetch detail
        detail_r = requests.get(
            f"{API_BASE}/v1/installs/{install_id}",
            headers=PHONE_AUTH_HEADER,
            timeout=5,
        )
        assert detail_r.status_code == 200, f"install detail failed: {detail_r.text}"
        detail = detail_r.json()
        assert len(detail["items"]) > 0, "No item breakdowns in install detail"
        print(f"[✓] Install detail breakdown retrieved successfully ({len(detail['items'])} items).")

        print("[PASS] Phone audit log & detail endpoint verified")
        passed_steps.append("5. Audit Log Verification")
    except Exception as e:
        print(f"[FAIL] Audit log verification failed: {e}")
        failed_steps.append("5. Audit Log Verification")

    # --------------------------------------------------------------------------
    # Final Summary
    # --------------------------------------------------------------------------
    print("\n" + "=" * 72)
    print("                           DEMO SUMMARY")
    print("=" * 72)
    for step in passed_steps:
        print(f"  [✓ PASS] {step}")
    for step in failed_steps:
        print(f"  [✗ FAIL] {step}")
    print("=" * 72)

    return len(failed_steps) == 0


if __name__ == "__main__":
    server = ensure_backend()
    try:
        success = run_demo()
        sys.exit(0 if success else 1)
    finally:
        if server:
            server.should_exit = True
