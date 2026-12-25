"""Tests for Phase 2 Step (b): Agent session checks, JWT caching, expiry, and kill switch."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from unittest.mock import patch

import pytest

from packguard_agent.cli import cmd_status
from packguard_agent.client import APIError, PackGuardClient
from packguard_agent.config import get_cached_session
from packguard_agent.jwt_verify import SessionTokenError, verify_session_token
from packguard_agent.pip_shim import handle_pip_command
from packguard_agent.session import ensure_active_session, handle_agent_event


# Minimal pure-Python Ed25519 signer for isolated unit tests
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = pow((_BY * _BY - 1) * pow(_D * _BY * _BY + 1, _Q - 2, _Q), (_Q + 3) // 8, _Q)
if (_BX * _BX - (_BY * _BY - 1) * pow(_D * _BY * _BY + 1, _Q - 2, _Q)) % _Q != 0:
    _BX = (_BX * _I) % _Q
if _BX % 2 != 0:
    _BX = _Q - _BX
_B = (_BX % _Q, _BY % _Q, 1, (_BX * _BY) % _Q)


def _padd(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (t1 * 2 * _D * t2) % _Q
    d = (z1 * 2 * z2) % _Q
    return ((b - a) * (d - c)) % _Q, ((d + c) * (b + a)) % _Q, ((d - c) * (d + c)) % _Q, ((b - a) * (b + a)) % _Q


def _pmul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _padd(q, p)
        p = _padd(p, p)
        s >>= 1
    return q


def _penc(p):
    x, y, z, _ = p
    zi = pow(z, _Q - 2, _Q)
    bits = ((y * zi) % _Q) | ((((x * zi) % _Q) & 1) << 255)
    return bits.to_bytes(32, "little")


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _mint_test_jwt(seed: bytes, agent_id: str, exp: int, session_id: str = "sess-1"):
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pk = _penc(_pmul(a, _B))
    header = _b64u(json.dumps({"alg": "EdDSA", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64u(
        json.dumps(
            {"sub": agent_id, "agent_id": agent_id, "session_id": session_id, "exp": exp},
            separators=(",", ":"),
        ).encode()
    )
    msg = f"{header}.{payload}".encode()
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _L
    rp = _penc(_pmul(r, _B))
    k = int.from_bytes(hashlib.sha512(rp + pk + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return f"{header}.{payload}.{_b64u(rp + s.to_bytes(32, 'little'))}", _b64u(pk)


@pytest.fixture
def isolated_agent_cfg(tmp_path, monkeypatch):
    monkeypatch.setattr("packguard_agent.config._CONFIG_DIR", tmp_path)
    monkeypatch.setattr("packguard_agent.config._CREDENTIALS_FILE", tmp_path / "credentials.json")
    monkeypatch.setattr("packguard_agent.config._CONFIG_FILE", tmp_path / "config.json")
    monkeypatch.setattr("packguard_agent.config._SESSION_FILE", tmp_path / "session.json")
    monkeypatch.delenv("_PACKGUARD_REAL_PIP", raising=False)
    monkeypatch.delenv("PACKGUARD_SESSION_REQUIRED", raising=False)
    monkeypatch.setattr("packguard_agent.config.keyring.get_password", lambda *a, **kw: None)
    monkeypatch.setattr("packguard_agent.config.keyring.set_password", lambda *a, **kw: None)
    return tmp_path


def test_shim_blocks_before_resolution_when_no_session(isolated_agent_cfg, capsys):
    """When SESSION_REQUIRED=true and no session exists, pip shim blocks BEFORE resolving."""
    with patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_test", "u@test.com")):
        with patch(
            "packguard_agent.pip_shim.PackGuardClient.get_current_session",
            return_value={
                "active": False,
                "agent_id": "agent-1",
                "verify_key": "k",
                "session_required": True,
            },
        ):
            with patch("packguard_agent.pip_shim.resolve_dependency_tree") as mock_resolve:
                with patch("packguard_agent.pip_shim.run_real_pip") as mock_pip:
                    code = handle_pip_command(["install", "requests"])
                    assert code == 1
                    mock_resolve.assert_not_called()
                    mock_pip.assert_not_called()

    out = capsys.readouterr().out
    assert "Open PackGuard on your phone and start a session." in out


def test_local_jwt_cache_survives_network_blip_and_fails_after_expiry(isolated_agent_cfg):
    """Cached JWT lets session continue on network blip, but fails closed after expiry."""
    seed = hashlib.sha256(b"unit-test-secret").digest()
    now = int(time.time())
    token, pk = _mint_test_jwt(seed, "agent-abc", exp=now + 600)

    # First call succeeds from backend and caches JWT locally
    client = PackGuardClient("http://127.0.0.1:8000")
    with patch("packguard_agent.session.get_agent_id", return_value="agent-abc"):
        with patch.object(
            client,
            "get_current_session",
            return_value={
                "active": True,
                "session_id": "sess-1",
                "agent_id": "agent-abc",
                "expires_at": "2030-01-01T00:00:00Z",
                "token": token,
                "verify_key": pk,
                "session_required": True,
            },
        ):
            res1 = ensure_active_session(client, "pg_live_x", now_ts=now)
            assert res1.allowed is True
            assert res1.active is True
            assert get_cached_session() is not None

        # Simulate short network blip -> local JWT signature & exp allow continuation
        with patch.object(client, "get_current_session", side_effect=APIError("blip")):
            res_blip = ensure_active_session(client, "pg_live_x", now_ts=now + 300)
            assert res_blip.allowed is True
            assert res_blip.offline_cached is True

            # After expiry -> must fail closed and clear cache
            res_expired = ensure_active_session(client, "pg_live_x", now_ts=now + 601)
            assert res_expired.allowed is False
            assert "Open PackGuard on your phone and start a session." in (res_expired.message or "")
            assert get_cached_session() is None


def test_jwt_rejects_wrong_agent_id_and_tampered_sig():
    seed = hashlib.sha256(b"unit-test-secret-2").digest()
    now = int(time.time())
    token, pk = _mint_test_jwt(seed, "agent-real", exp=now + 600)

    with pytest.raises(SessionTokenError, match="different agent_id"):
        verify_session_token(token, pk, expected_agent_id="agent-other", now_ts=now)

    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(SessionTokenError):
        verify_session_token(tampered, pk, expected_agent_id="agent-real", now_ts=now)


def test_session_ended_event_immediately_clears_cache(isolated_agent_cfg):
    seed = hashlib.sha256(b"kill-secret").digest()
    now = int(time.time())
    token, pk = _mint_test_jwt(seed, "agent-kill", exp=now + 600)
    handle_agent_event("session_started", {"token": token, "verify_key": pk})
    assert get_cached_session() is not None

    handle_agent_event("session_ended", {"session_id": "sess-1", "ended_by": "kill_switch"})
    assert get_cached_session() is None


def test_cli_status_displays_session_state(isolated_agent_cfg, capsys):
    seed = hashlib.sha256(b"status-secret").digest()
    now = int(time.time())
    token, pk = _mint_test_jwt(seed, "agent-stat", exp=now + 3600)

    with patch("packguard_agent.cli.get_credentials", return_value=("pg_live_stat", "user@test.com")):
        with patch(
            "packguard_agent.cli.get_session_status_summary",
            return_value={
                "state": "Active",
                "time_left": "59m 12s",
                "expires_at": "2030-01-01T00:00:00Z",
                "session_id": "sess-1",
                "offline_cached": False,
            },
        ):
            code = cmd_status(None)
            assert code == 0

    out = capsys.readouterr().out
    assert "Active" in out
    assert "59m 12s" in out


def test_cli_status_reports_unauthorized_agent_token(isolated_agent_cfg, capsys):
    from unittest.mock import MagicMock
    from packguard_agent.client import UnauthorizedError
    from packguard_agent.session import get_session_status_summary

    mock_client = MagicMock()
    mock_client.get_current_session.side_effect = UnauthorizedError("Agent token is invalid or revoked. Run: packguard login")

    summary = get_session_status_summary(client=mock_client, token="pg_live_bad")
    assert summary["unauthorized"] is True
    assert summary["state"] == "Unauthorized"

    with patch("packguard_agent.cli.get_credentials", return_value=("pg_live_bad", "user@test.com")):
        with patch("packguard_agent.cli.get_session_status_summary", return_value=summary):
            code = cmd_status(None)
            assert code == 0

    out = capsys.readouterr().out
    assert "Invalid or revoked" in out
