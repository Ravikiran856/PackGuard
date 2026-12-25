"""
PackGuard Phase 2 End-to-End Demo Script.

Demonstrates all Phase 2 capabilities against an isolated FastAPI backend +
local PEP 503 PyPI proxy + mock upstream PEP 503 wheel index:
  1. No session active      -> Blocked (403 SESSION_REQUIRED & proxy 503)
  2. Start session on phone -> Issued EdDSA JWT bound to agent_id
  3. Safe install           -> Allowed (score < 20)
  4. Score 20-59 package    -> PENDING_APPROVAL -> Phone approves -> Allowed
  5. Malicious package      -> Permanently Blocked (>= 60 / MAL-*, proxy 403)
  6. Kill switch            -> Session ended -> Blocked again immediately
  7. `python -m pip install` going end-to-end through the Local PyPI Proxy

Usage:
  python demo_phase2.py
"""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

# Configure Phase 2 SECURE profile strictly before importing backend modules
os.environ["ALLOW_DEV_AUTH_BYPASS"] = "false"
os.environ["SESSION_REQUIRED"] = "true"
os.environ["POLICY_MODE"] = "approval"
os.environ["ALLOW_BEARER_AGENT_FALLBACK"] = "false"
os.environ["DEBUG"] = "false"
# Generate ephemeral high-entropy secret in memory only (never stored in repo)
os.environ["SESSION_JWT_SECRET"] = secrets.token_urlsafe(48)

ROOT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT_DIR / "packguard_backend"))
sys.path.insert(0, str(ROOT_DIR / "packguard_agent"))

import requests
import uvicorn


def _build_wheel(pkg: str, ver: str) -> tuple[str, bytes, str]:
    fname = f"{pkg.replace('-', '_')}-{ver}-py3-none-any.whl"
    dist = f"{pkg.replace('-', '_')}-{ver}.dist-info"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{pkg.replace('-', '_')}/__init__.py", f'__version__ = "{ver}"\n')
        zf.writestr(f"{dist}/METADATA", f"Metadata-Version: 2.1\nName: {pkg}\nVersion: {ver}\n")
        zf.writestr(f"{dist}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        zf.writestr(f"{dist}/RECORD", "")
    raw = buf.getvalue()
    return fname, raw, hashlib.sha256(raw).hexdigest().lower()


def _start_mock_upstream_pypi(wheels: dict[str, tuple[str, bytes, str]]) -> tuple[ThreadingHTTPServer, str]:
    class _UpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path.startswith("/simple/"):
                pkg = path.strip("/").split("/")[-1]
                if pkg not in wheels:
                    self.send_response(404)
                    self.end_headers()
                    return
                fname, _, sha = wheels[pkg]
                body = json.dumps(
                    {
                        "meta": {"api-version": "1.1"},
                        "name": pkg,
                        "files": [{"filename": fname, "url": f"/files/{fname}", "hashes": {"sha256": sha}}],
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.pypi.simple.v1+json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path.startswith("/files/"):
                fname = path.split("/files/", 1)[1]
                for _, (wf, raw, _) in wheels.items():
                    if wf == fname:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/simple"


def _find_free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_demo() -> bool:
    print("=" * 76)
    print("        PACKGUARD PHASE 2: END-TO-END SECURITY WORKFLOW DEMO")
    print("=" * 76)

    tmp_dir = Path(tempfile.mkdtemp(prefix="packguard_phase2_demo_"))

    # Isolate agent config directory so host ~/.packguard is never mutated
    from packguard_agent import config as agent_config
    from packguard_agent import signing as agent_signing

    agent_config._CONFIG_DIR = tmp_dir
    agent_config._CREDENTIALS_FILE = tmp_dir / "credentials.json"
    agent_config._CONFIG_FILE = tmp_dir / "config.json"
    agent_config._SESSION_FILE = tmp_dir / "session.json"
    agent_config._PROXY_CONFIG_FILE = tmp_dir / "proxy.json"
    agent_config._PROXY_STATE_FILE = tmp_dir / "proxy_state.json"

    # Disable OS keyring mutation during automated demo
    agent_config.keyring.get_password = lambda *a, **kw: None  # type: ignore[assignment]
    agent_config.keyring.set_password = lambda *a, **kw: None  # type: ignore[assignment]
    agent_signing.keyring.get_password = lambda *a, **kw: None  # type: ignore[assignment]
    agent_signing.keyring.set_password = lambda *a, **kw: None  # type: ignore[assignment]

    backend_port = _find_free_port()
    api_base = f"http://127.0.0.1:{backend_port}"
    phone_hdrs = {"Authorization": "Bearer dev:demo-user:analyst@packguard.dev"}

    from app.core.config import get_settings
    from app.core.security import AuthenticatedUser, get_current_user
    from app.services.firebase_service import _MEMORY
    from main import create_app

    get_settings.cache_clear()
    app = create_app()
    # Verify dev-bypass tokens are rejected when ALLOW_DEV_AUTH_BYPASS=false before wiring demo phone override
    uvi_cfg = uvicorn.Config(app, host="127.0.0.1", port=backend_port, log_level="error")
    backend_srv = uvicorn.Server(uvi_cfg)
    threading.Thread(target=backend_srv.run, daemon=True).start()

    for _ in range(40):
        try:
            if requests.get(f"{api_base}/api/v1/health", timeout=0.5).status_code == 200:
                break
        except Exception:
            time.sleep(0.25)

    dev_rejected = requests.post(
        f"{api_base}/v1/sessions",
        json={"agent_id": "probe", "duration": "1h"},
        headers=phone_hdrs,
        timeout=5,
    )
    assert dev_rejected.status_code != 201, "Expected dev bypass token to fail in secure profile!"
    print(f"[Profile: secure] Confirmed dev-auth bypass rejected (HTTP {dev_rejected.status_code})")

    # Wire simulated phone user for automated non-interactive demo
    async def _demo_phone_user() -> AuthenticatedUser:
        return AuthenticatedUser(uid="demo-user", email="analyst@packguard.dev", display_name="Demo User")

    app.dependency_overrides[get_current_user] = _demo_phone_user

    safe_whl = _build_wheel("safe-demo-lib", "1.0.0")
    mid_whl = _build_wheel("mid-review-lib", "1.0.0")
    evil_whl = _build_wheel("evil-malware-lib", "1.0.0")

    _MEMORY["scan_cache"][safe_whl[2]] = {
        "packageName": "safe-demo-lib",
        "version": "1.0.0",
        "riskScore": 8.0,
        "riskLabel": "safe",
        "findings": [],
        "reasons": ["Verified clean"],
        "hardRuleTriggered": None,
        "scanId": "demo-safe",
    }
    _MEMORY["scan_cache"][mid_whl[2]] = {
        "packageName": "mid-review-lib",
        "version": "1.0.0",
        "riskScore": 36.0,
        "riskLabel": "suspicious",
        "findings": [{"category": "Process", "title": "subprocess.Popen", "file_path": "runner.py", "line_number": 18, "severity": "medium"}],
        "reasons": ["Uses subprocess.Popen in runner.py:18"],
        "hardRuleTriggered": None,
        "scanId": "demo-mid",
    }
    _MEMORY["scan_cache"][evil_whl[2]] = {
        "packageName": "evil-malware-lib",
        "version": "1.0.0",
        "riskScore": 94.0,
        "riskLabel": "high_risk",
        "findings": [{"category": "Malware", "title": "Base64 reverse shell", "file_path": "setup.py", "line_number": 9, "severity": "high"}],
        "reasons": ["Reverse shell dropper detected"],
        "hardRuleTriggered": "Known malicious package advisory (MAL-2025-DEMO)",
        "scanId": "demo-evil",
    }

    upstream_srv, upstream_simple = _start_mock_upstream_pypi(
        {
            "safe-demo-lib": safe_whl,
            "mid-review-lib": mid_whl,
            "evil-malware-lib": evil_whl,
        }
    )

    from packguard_agent.client import PackGuardClient, SessionRequiredError
    from packguard_agent.proxy import PackGuardProxyServer, build_proxy_index_url

    local_proxy_tok = secrets.token_urlsafe(16)
    proxy = PackGuardProxyServer(
        ("127.0.0.1", 0),
        local_token=local_proxy_tok,
        api_url=api_base,
        upstream_simple_url=upstream_simple,
        require_session=True,
    )
    proxy_port = proxy.server_address[1]
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    proxy_auth = ("packguard", local_proxy_tok)
    proxy_base = f"http://127.0.0.1:{proxy_port}"

    try:
        client = PackGuardClient(base_url=api_base)

        # Link workstation using Ed25519 keypair + 6-digit code
        print("\n[Setup] Linking workstation with Ed25519 public key...")
        link_info = client.link_start("demo-workstation", sys.platform)
        confirm = requests.post(
            f"{api_base}/v1/link/confirm",
            json={"user_code": link_info["user_code"]},
            headers=phone_hdrs,
            timeout=5,
        ).json()
        poll = client.link_poll(link_info["device_code"])
        agent_id = confirm["agent_id"]
        agent_token = poll["agent_token"]
        agent_config.set_credentials(agent_token, "analyst@packguard.dev", agent_id=agent_id)
        print(f"  ✓ Linked agent {agent_id} (key_id registered; Ed25519 strict signing active)")

        # 1. No active session -> blocked
        print("\n[Step 1] Attempting install with NO active phone session...")
        blocked_no_session = False
        try:
            client.evaluate_batch(
                requested=["safe-demo-lib"],
                items=[{"name": "safe-demo-lib", "version": "1.0.0", "sha256": safe_whl[2], "filename": safe_whl[0]}],
                token=agent_token,
            )
        except SessionRequiredError as exc:
            blocked_no_session = True
            print(f"  ✓ Backend rejected with SESSION_REQUIRED: {exc}")
        assert blocked_no_session, "Expected SESSION_REQUIRED before session start"
        proxy_503 = requests.get(
            f"{proxy_base}/packages/safe-demo-lib/1.0.0/{safe_whl[2]}/{safe_whl[0]}",
            auth=proxy_auth,
            timeout=5,
        )
        assert proxy_503.status_code == 503
        print(f"  ✓ Local proxy returned HTTP {proxy_503.status_code}: {proxy_503.text}")

        # 2. Start session on phone
        print("\n[Step 2] Starting 1h session on phone app...")
        sess_resp = requests.post(
            f"{api_base}/v1/sessions",
            json={"agent_id": agent_id, "duration": "1h"},
            headers=phone_hdrs,
            timeout=5,
        )
        assert sess_resp.status_code == 201
        sess = sess_resp.json()
        session_id = sess["session_id"]
        print(f"  ✓ Session {session_id} active (expires {sess['expires_at']})")

        # 3. Safe install -> Allowed
        print("\n[Step 3] Evaluating safe package (safe-demo-lib, score 8.0)...")
        safe_dec = client.evaluate_batch(
            requested=["safe-demo-lib"],
            items=[{"name": "safe-demo-lib", "version": "1.0.0", "sha256": safe_whl[2], "filename": safe_whl[0]}],
            token=agent_token,
            session_token=sess["token"],
        )
        assert safe_dec["verdict"] == "ALLOW"
        print(f"  ✓ Verdict: {safe_dec['verdict']} (score {safe_dec['highest_risk']:.1f} < 20)")

        # 4. Score 20-59 package -> Phone approval
        print("\n[Step 4] Evaluating borderline package (mid-review-lib, score 36.0)...")
        mid_dec = client.evaluate_batch(
            requested=["mid-review-lib"],
            items=[{"name": "mid-review-lib", "version": "1.0.0", "sha256": mid_whl[2], "filename": mid_whl[0], "parent": "analytics-cli"}],
            token=agent_token,
            session_token=sess["token"],
        )
        assert mid_dec["verdict"] == "PENDING_APPROVAL"
        approval_id = mid_dec["pending_approval_ids"][0]
        print(f"  ✓ Verdict: PENDING_APPROVAL (approval_id={approval_id})")
        print("  [*] Simulating phone biometric Approve tap...")
        appr_resp = requests.post(
            f"{api_base}/v1/approvals/{approval_id}",
            json={"decision": "approve"},
            headers=phone_hdrs,
            timeout=5,
        ).json()
        assert appr_resp["overall_verdict"] == "ALLOW"
        events = client.poll_agent_events(token=agent_token, since=0, timeout=1.0)
        assert any(e["event"] == "decision_ready" and e["data"]["verdict"] == "ALLOW" for e in events)
        print("  ✓ Phone approved; agent received decision_ready(ALLOW) event")

        # 5. Malicious package -> Blocked (and proxy 403)
        print("\n[Step 5] Evaluating malicious package (evil-malware-lib, score 94.0 / MAL-*)...")
        evil_proxy = requests.get(
            f"{proxy_base}/packages/evil-malware-lib/1.0.0/{evil_whl[2]}/{evil_whl[0]}",
            auth=proxy_auth,
            timeout=10,
        )
        assert evil_proxy.status_code == 403
        print(f"  ✓ Local proxy returned HTTP {evil_proxy.status_code}: {evil_proxy.text}")

        # 6. Kill switch -> Blocked again
        print("\n[Step 6] Triggering Phone Kill Switch...")
        kill = requests.delete(
            f"{api_base}/v1/sessions/{session_id}?kill_switch=true",
            headers=phone_hdrs,
            timeout=5,
        ).json()
        assert kill["ended_by"] == "kill_switch"
        after_kill = requests.get(
            f"{proxy_base}/packages/safe-demo-lib/1.0.0/{safe_whl[2]}/{safe_whl[0]}",
            auth=proxy_auth,
            timeout=5,
        )
        assert after_kill.status_code == 503
        print(f"  ✓ Kill switch ended session; proxy immediately returned HTTP {after_kill.status_code}: {after_kill.text}")

        # 7. Restart session and run real `python -m pip install` through Local PyPI Proxy
        print("\n[Step 7] Re-opening session & running real `python -m pip install` through Local PyPI Proxy...")
        sess2 = requests.post(
            f"{api_base}/v1/sessions",
            json={"agent_id": agent_id, "duration": "30m"},
            headers=phone_hdrs,
            timeout=5,
        ).json()
        site_dir = tmp_dir / "demo_site"
        index_url = build_proxy_index_url(proxy_port, local_proxy_tok)
        pip_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--no-deps",
                "--no-cache-dir",
                "--disable-pip-version-check",
                "--index-url",
                index_url,
                "--target",
                str(site_dir),
                "safe-demo-lib==1.0.0",
            ],
            capture_output=True,
            text=True,
        )
        assert pip_proc.returncode == 0, f"pip failed: {pip_proc.stderr}"
        assert (site_dir / "safe_demo_lib" / "__init__.py").exists()
        print(f"  ✓ `python -m pip install safe-demo-lib==1.0.0` succeeded via proxy ({site_dir})")

        # Audit log summary
        audit = requests.get(f"{api_base}/v1/audit", headers=phone_hdrs, timeout=5).json()
        print(f"\n[Audit Log] Recorded {audit['total']} immutable security event(s) cleanly.")
        print("\n" + "=" * 76)
        print("  ALL 7 PHASE 2 DEMO STEPS PASSED!")
        print("=" * 76)
        return True
    finally:
        proxy.shutdown()
        proxy.server_close()
        upstream_srv.shutdown()
        upstream_srv.server_close()
        backend_srv.should_exit = True
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    ok = run_demo()
    sys.exit(0 if ok else 1)
