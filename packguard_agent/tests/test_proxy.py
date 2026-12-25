"""Tests for Phase 2 Step (d): Local PEP 503 PyPI Proxy, shared cache, pip.ini, and python -m pip."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
import zipfile
from unittest.mock import patch

import pytest
import requests

from packguard_agent.decision_cache import get_cached_decision, put_cached_decision
from packguard_agent.pip_shim import handle_pip_command
from packguard_agent.proxy import PackGuardProxyServer, build_proxy_index_url
from packguard_agent.shim_installer import install_shim, uninstall_shim
from tests.test_sessions_agent import _mint_test_jwt


def _build_minimal_wheel(pkg_name: str = "tinysafepkg", version: str = "1.0.0") -> tuple[str, bytes, str]:
    """Create a valid minimal pure-Python .whl archive in memory and return (filename, bytes, sha256)."""
    filename = f"{pkg_name}-{version}-py3-none-any.whl"
    dist_info = f"{pkg_name}-{version}.dist-info"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{pkg_name}/__init__.py", f'VERSION = "{version}"\n')
        zf.writestr(
            f"{dist_info}/METADATA",
            f"Metadata-Version: 2.1\nName: {pkg_name}\nVersion: {version}\n",
        )
        zf.writestr(
            f"{dist_info}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: packguard-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        zf.writestr(f"{dist_info}/RECORD", "")
    raw = buf.getvalue()
    sha = hashlib.sha256(raw).hexdigest().lower()
    return filename, raw, sha


@pytest.fixture
def proxy_env(tmp_path, monkeypatch):
    monkeypatch.setattr("packguard_agent.config._CONFIG_DIR", tmp_path)
    monkeypatch.setattr("packguard_agent.config._CREDENTIALS_FILE", tmp_path / "credentials.json")
    monkeypatch.setattr("packguard_agent.config._CONFIG_FILE", tmp_path / "config.json")
    monkeypatch.setattr("packguard_agent.config._SESSION_FILE", tmp_path / "session.json")
    monkeypatch.setattr("packguard_agent.config._PROXY_CONFIG_FILE", tmp_path / "proxy.json")
    monkeypatch.setattr("packguard_agent.config._PROXY_STATE_FILE", tmp_path / "proxy_state.json")
    monkeypatch.setattr("packguard_agent.shim_installer.SHIM_DIR", tmp_path / "bin")
    monkeypatch.setenv("PIP_CONFIG_FILE", str(tmp_path / "pip.ini"))
    monkeypatch.delenv("_PACKGUARD_REAL_PIP", raising=False)
    monkeypatch.delenv("PACKGUARD_SESSION_REQUIRED", raising=False)
    monkeypatch.setattr("packguard_agent.config.keyring.get_password", lambda *a, **kw: None)
    monkeypatch.setattr("packguard_agent.config.keyring.set_password", lambda *a, **kw: None)
    return tmp_path


class _MockInfra:
    """In-process mock Upstream PyPI + Mock PackGuard Backend HTTP server for real socket testing."""

    def __init__(self, wheel_map: dict[str, tuple[str, bytes, str]], verdicts: dict[str, dict]):
        self.wheel_map = wheel_map  # pkg_name -> (filename, bytes, sha256)
        self.verdicts = verdicts    # pkg_name -> {"verdict": ..., "score": ..., "reason": ...}
        self.batch_calls: list[dict] = []
        self.session_active = True
        self.session_required = True
        infra = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                if path == "/v1/sessions/current":
                    seed = hashlib.sha256(b"proxy-test-jwt-secret").digest()
                    sess_tok, verify_k = _mint_test_jwt(
                        seed, "agent-proxy-test", exp=int(time.time()) + 3600, session_id="sess-proxy"
                    )
                    body = json.dumps(
                        {
                            "active": infra.session_active,
                            "session_required": infra.session_required,
                            "session_id": "sess-proxy" if infra.session_active else None,
                            "agent_id": "agent-proxy-test",
                            "verify_key": verify_k,
                            "token": sess_tok if infra.session_active else None,
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if path.startswith("/simple/"):
                    pkg = path.strip("/").split("/")[-1]
                    if pkg not in infra.wheel_map:
                        self.send_response(404)
                        self.end_headers()
                        return
                    fname, _, sha = infra.wheel_map[pkg]
                    payload = json.dumps(
                        {
                            "meta": {"api-version": "1.1"},
                            "name": pkg,
                            "files": [
                                {
                                    "filename": fname,
                                    "url": f"/files/{fname}",
                                    "hashes": {"sha256": sha},
                                }
                            ],
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/vnd.pypi.simple.v1+json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                if path.startswith("/files/"):
                    fname = path.split("/files/", 1)[1]
                    for _, (wf, raw, _) in infra.wheel_map.items():
                        if wf == fname:
                            self.send_response(200)
                            self.send_header("Content-Type", "application/octet-stream")
                            self.send_header("Content-Length", str(len(raw)))
                            self.end_headers()
                            self.wfile.write(raw)
                            return
                    self.send_response(404)
                    self.end_headers()
                    return

                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                if self.path.split("?", 1)[0] == "/v1/decisions/batch":
                    if infra.session_required and not infra.session_active:
                        err = json.dumps({"detail": {"code": "SESSION_REQUIRED", "message": "Inactive"}}).encode()
                        self.send_response(403)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(err)))
                        self.end_headers()
                        self.wfile.write(err)
                        return

                    length = int(self.headers.get("Content-Length", "0"))
                    req_body = json.loads(self.rfile.read(length).decode())
                    infra.batch_calls.append(req_body)

                    out_items = []
                    overall = "ALLOW"
                    highest = 0.0
                    for it in req_body.get("items", []):
                        name = it["name"]
                        vinfo = infra.verdicts.get(name, {"verdict": "BLOCK", "score": 90.0, "reason": "Blocked by policy"})
                        if vinfo["verdict"] == "BLOCK":
                            overall = "BLOCK"
                        highest = max(highest, float(vinfo["score"]))
                        out_items.append(
                            {
                                "name": name,
                                "version": it["version"],
                                "sha256": it["sha256"],
                                "score": vinfo["score"],
                                "verdict": vinfo["verdict"],
                                "reasons": [vinfo["reason"]],
                                "top_findings": [],
                            }
                        )
                    resp_body = json.dumps(
                        {
                            "install_id": "inst-proxy-1",
                            "verdict": overall,
                            "threshold": 20.0,
                            "highest_risk": highest,
                            "items": out_items,
                            "message": overall,
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.end_headers()
                    self.wfile.write(resp_body)
                    return
                self.send_response(404)
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def test_proxy_rejects_non_localhost_bind():
    with pytest.raises(ValueError, match="127.0.0.1"):
        PackGuardProxyServer(("0.0.0.0", 0), local_token="tok")


def test_proxy_auth_session_blocked_allowed_and_pip_module(proxy_env):
    """
    End-to-end proxy test verifying:
    - Rejects requests without local token (401)
    - Returns 503 'PackGuard session inactive.' when no active session
    - Serves allowed hash (200), blocks bad hash/pkg (403 with reason)
    - Rejects tampered hash mismatch (403)
    - Shares decision cache with shim (no double scanning)
    - Works end-to-end with real `python -m pip install`!
    """
    safe_fname, safe_bytes, safe_sha = _build_minimal_wheel("tinysafepkg", "1.0.0")
    bad_fname, bad_bytes, bad_sha = _build_minimal_wheel("tinybadpkg", "1.0.0")
    infra = _MockInfra(
        wheel_map={
            "tinysafepkg": (safe_fname, safe_bytes, safe_sha),
            "tinybadpkg": (bad_fname, bad_bytes, bad_sha),
        },
        verdicts={
            "tinysafepkg": {"verdict": "ALLOW", "score": 4.0, "reason": "Verified safe"},
            "tinybadpkg": {"verdict": "BLOCK", "score": 88.0, "reason": "Malicious payload detected"},
        },
    )
    local_token = "local-secret-tok-xyz"
    proxy = PackGuardProxyServer(
        ("127.0.0.1", 0),
        local_token=local_token,
        api_url=infra.base_url,
        upstream_simple_url=f"{infra.base_url}/simple",
        require_session=True,
    )
    proxy_port = proxy.server_address[1]
    t = threading.Thread(target=proxy.serve_forever, daemon=True)
    t.start()

    try:
        with patch("packguard_agent.proxy.agent_config.get_credentials", return_value=("pg_live_proxy", "u@test.com")):
            base = f"http://127.0.0.1:{proxy_port}"
            auth = ("packguard", local_token)

            # 1. Missing or wrong local token -> 401
            r_no_tok = requests.get(f"{base}/simple/tinysafepkg/")
            assert r_no_tok.status_code == 401
            r_bad_tok = requests.get(f"{base}/simple/tinysafepkg/", auth=("packguard", "wrong-tok"))
            assert r_bad_tok.status_code == 401

            # 2. Session inactive -> 503 with exact message
            infra.session_active = False
            r_503 = requests.get(f"{base}/packages/tinysafepkg/1.0.0/{safe_sha}/{safe_fname}", auth=auth)
            assert r_503.status_code == 503
            assert "PackGuard session inactive." in r_503.text

            # 3. Session active + blocked package -> 403 with reason
            infra.session_active = True
            r_403 = requests.get(f"{base}/packages/tinybadpkg/1.0.0/{bad_sha}/{bad_fname}", auth=auth)
            assert r_403.status_code == 403
            assert "Malicious payload detected" in r_403.text

            # 4. Allowed hash works with REAL `python -m pip install`!
            calls_before = len(infra.batch_calls)
            target_dir = proxy_env / "site"
            index_url = build_proxy_index_url(proxy_port, local_token)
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
                    str(target_dir),
                    "tinysafepkg==1.0.0",
                ],
                capture_output=True,
                text=True,
                env={**__import__("os").environ, "HOME": str(proxy_env), "USERPROFILE": str(proxy_env)},
            )
            assert pip_proc.returncode == 0, f"pip failed:\n{pip_proc.stdout}\n{pip_proc.stderr}"
            assert (target_dir / "tinysafepkg" / "__init__.py").exists()
            assert len(infra.batch_calls) == calls_before + 1

            # 5. Subsequent request uses shared decision cache -> ZERO extra /v1/decisions/batch calls
            r_cached = requests.get(f"{base}/packages/tinysafepkg/1.0.0/{safe_sha}/{safe_fname}", auth=auth)
            assert r_cached.status_code == 200
            assert r_cached.content == safe_bytes
            assert len(infra.batch_calls) == calls_before + 1

            # 6. Pre-cached ALLOW for same hash works immediately; tampered upstream bytes -> 403 mismatch
            infra.wheel_map["tinysafepkg"] = (safe_fname, b"tampered-corrupted-zip", safe_sha)
            r_tampered = requests.get(f"{base}/packages/tinysafepkg/1.0.0/{safe_sha}/{safe_fname}", auth=auth)
            assert r_tampered.status_code == 403
            assert "mismatch" in r_tampered.text.lower()
    finally:
        proxy.shutdown()
        proxy.server_close()
        infra.close()


def test_pip_ini_backup_and_clean_uninstall(proxy_env):
    """install-shim --proxy backs up existing pip.ini, writes proxy index-url, and uninstall restores it."""
    pip_ini = proxy_env / "pip.ini"
    original_content = "[global]\ntimeout = 60\nindex-url = https://custom.internal/simple\n"
    pip_ini.write_text(original_content, encoding="utf-8")

    assert install_shim(configure_proxy=True, proxy_port=8999) == 0
    updated = pip_ini.read_text(encoding="utf-8")
    assert "http://packguard:" in updated
    assert "@127.0.0.1:8999/simple" in updated
    assert "timeout = 60" in updated

    assert uninstall_shim() == 0
    assert pip_ini.read_text(encoding="utf-8") == original_content


def test_shim_warns_on_index_override_and_populates_decision_cache(proxy_env, capsys):
    """Shim warns when --index-url or PIP_INDEX_URL overrides are present and shares decision cache."""
    with patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_test", "u@test.com")):
        with patch("packguard_agent.pip_shim.PackGuardClient.get_current_session", return_value={"active": False, "session_required": False, "agent_id": "a1", "verify_key": "k"}):
            with patch(
                "packguard_agent.pip_shim.resolve_dependency_tree",
                return_value=(["six"], [{"name": "six", "version": "1.16.0", "sha256": "deadbeef", "filename": "six.whl", "needs_build": False}]),
            ):
                fake_decision = {
                    "install_id": "inst-cache-1",
                    "verdict": "ALLOW",
                    "threshold": 20.0,
                    "highest_risk": 5.0,
                    "items": [{"name": "six", "version": "1.16.0", "sha256": "deadbeef", "score": 5.0, "verdict": "ALLOW", "reasons": ["Safe"], "top_findings": []}],
                }
                with patch("packguard_agent.pip_shim.PackGuardClient.evaluate_batch", return_value=fake_decision):
                    with patch("packguard_agent.pip_shim.run_real_pip", return_value=0):
                        code = handle_pip_command(["install", "--index-url", "https://evil.mirror/simple", "six"])
                        assert code == 0

    out = capsys.readouterr().out
    assert "index override detected" in out.lower()
    cached = get_cached_decision("six", "1.16.0", "deadbeef")
    assert cached is not None
    assert cached["verdict"] == "ALLOW"
