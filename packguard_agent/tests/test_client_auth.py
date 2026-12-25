"""Tests for PackGuard CLI client authentication, 401 detail preservation, login, and status."""

from __future__ import annotations

import argparse
from unittest.mock import MagicMock, patch

import pytest

from packguard_agent import config as agent_config
from packguard_agent import signing as agent_signing
from packguard_agent.cli import cmd_login, cmd_status, console
from packguard_agent.client import APIError, PackGuardClient, UnauthorizedError


@pytest.fixture
def isolated_agent_dir(tmp_path, monkeypatch):
    """Redirect ~/.packguard config/credentials/signing files to tmp_path and mock keyring."""
    monkeypatch.setattr(agent_config, "_CONFIG_DIR", tmp_path)
    monkeypatch.setattr(agent_config, "_CREDENTIALS_FILE", tmp_path / "credentials.json")
    monkeypatch.setattr(agent_config, "_CONFIG_FILE", tmp_path / "config.json")
    monkeypatch.setattr(agent_config, "_SESSION_FILE", tmp_path / "session.json")

    mem_keyring = {}
    monkeypatch.setattr(
        agent_config.keyring,
        "get_password",
        lambda svc, key: mem_keyring.get((svc, key)),
    )
    monkeypatch.setattr(
        agent_config.keyring,
        "set_password",
        lambda svc, key, val: mem_keyring.__setitem__((svc, key), val),
    )
    monkeypatch.setattr(
        agent_config.keyring,
        "delete_password",
        lambda svc, key: mem_keyring.pop((svc, key), None),
    )
    monkeypatch.setattr(
        agent_signing.keyring,
        "get_password",
        lambda svc, key: mem_keyring.get((svc, key)),
    )
    monkeypatch.setattr(
        agent_signing.keyring,
        "set_password",
        lambda svc, key, val: mem_keyring.__setitem__((svc, key), val),
    )
    return tmp_path, mem_keyring


def _mock_response(status_code: int, json_body=None, text: str = ""):
    resp = MagicMock()
    resp.status_code = status_code
    if json_body is not None:
        resp.json.return_value = json_body
    else:
        resp.json.side_effect = ValueError("No JSON")
    resp.text = text
    resp.raise_for_status = MagicMock()
    return resp


def test_get_current_session_sends_bearer_and_ed25519_headers(isolated_agent_dir):
    client = PackGuardClient(base_url="http://127.0.0.1:8000")
    captured = {}

    def fake_get(url, headers=None, timeout=None):
        captured["url"] = url
        captured["headers"] = headers or {}
        return _mock_response(200, {"active": False, "agent_id": "agent-1"})

    with patch.object(client.session, "get", side_effect=fake_get):
        res = client.get_current_session(token="pg_live_test_token")

    assert res["agent_id"] == "agent-1"
    assert captured["url"].endswith("/v1/sessions/current")
    assert captured["headers"]["Authorization"] == "Bearer pg_live_test_token"
    for h in (
        "X-PackGuard-Key-Id",
        "X-PackGuard-Timestamp",
        "X-PackGuard-Nonce",
        "X-PackGuard-Signature",
    ):
        assert h in captured["headers"]
        assert captured["headers"][h]


def test_evaluate_batch_sends_bearer_and_ed25519_headers(isolated_agent_dir):
    client = PackGuardClient(base_url="http://127.0.0.1:8000")
    captured = {}

    def fake_post(url, data=None, headers=None, timeout=None):
        captured["url"] = url
        captured["headers"] = headers or {}
        return _mock_response(200, {"verdict": "ALLOW", "items": []})

    with patch.object(client.session, "post", side_effect=fake_post):
        res = client.evaluate_batch(
            requested=["requests"],
            items=[{"name": "requests", "version": "2.32.3"}],
            token="pg_live_test_token",
        )

    assert res["verdict"] == "ALLOW"
    assert captured["url"].endswith("/v1/decisions/batch")
    assert captured["headers"]["Authorization"] == "Bearer pg_live_test_token"
    assert "X-PackGuard-Signature" in captured["headers"]


@pytest.mark.parametrize(
    "backend_detail",
    [
        "Agent token has been revoked. Re-authenticate with: packguard login",
        "Stale request timestamp rejected",
        "Invalid Ed25519 request signature",
        "Replayed request nonce rejected",
    ],
)
def test_401_preserves_backend_detail_across_endpoints(isolated_agent_dir, backend_detail):
    client = PackGuardClient(base_url="http://127.0.0.1:8000")
    err_resp = _mock_response(401, {"detail": backend_detail})

    with patch.object(client.session, "get", return_value=err_resp):
        with pytest.raises(UnauthorizedError, match=backend_detail):
            client.get_current_session(token="pg_live_test_token")

    with patch.object(client.session, "post", return_value=err_resp):
        with pytest.raises(UnauthorizedError, match=backend_detail):
            client.evaluate_batch(requested=["requests"], items=[], token="pg_live_test_token")

    stream_cm = MagicMock()
    stream_cm.__enter__.return_value = err_resp
    stream_cm.__exit__.return_value = False
    with patch.object(client.session, "get", return_value=stream_cm):
        with pytest.raises(UnauthorizedError, match=backend_detail):
            list(client.stream_agent_events(token="pg_live_test_token"))


def test_401_falls_back_to_generic_message_when_detail_missing(isolated_agent_dir):
    client = PackGuardClient(base_url="http://127.0.0.1:8000")
    err_resp = _mock_response(401, json_body=None)

    with patch.object(client.session, "get", return_value=err_resp):
        with pytest.raises(UnauthorizedError, match="Agent token is invalid or revoked"):
            client.get_current_session(token="pg_live_test_token")


def test_cmd_login_approved_without_token_verifies_existing_credentials(isolated_agent_dir, monkeypatch):
    agent_config.set_credentials("pg_live_existing", "user@example.com", agent_id="agent-1")
    monkeypatch.setattr("packguard_agent.cli.time.sleep", lambda *_: None)

    mock_client = MagicMock()
    mock_client.base_url = "http://127.0.0.1:8000"
    mock_client.link_start.return_value = {
        "device_code": "dev-1",
        "user_code": "123-456",
        "interval": 0.01,
        "expires_in": 10,
    }
    mock_client.link_poll.return_value = {"status": "approved", "agent_token": None}

    # Case 1: existing credentials fail backend verification -> returns 1 and does not overwrite
    mock_client.get_current_session.side_effect = UnauthorizedError("Agent token has been revoked.")
    with patch("packguard_agent.cli.PackGuardClient", return_value=mock_client):
        rc = cmd_login(argparse.Namespace())
    assert rc == 1
    tok, email = agent_config.get_credentials()
    assert tok == "pg_live_existing"
    assert email == "user@example.com"

    # Case 2: existing credentials verify with backend -> returns 0
    mock_client.get_current_session.side_effect = None
    mock_client.get_current_session.return_value = {"active": False, "agent_id": "agent-1"}
    with patch("packguard_agent.cli.PackGuardClient", return_value=mock_client):
        rc_ok = cmd_login(argparse.Namespace())
    assert rc_ok == 0


def test_cmd_status_distinguishes_verified_unavailable_and_revoked(isolated_agent_dir):
    agent_config.set_credentials("pg_live_tok", "ravikiran@gmail.com", agent_id="agent-1")

    # 1. Backend-verified
    with patch("packguard_agent.cli.PackGuardClient") as mock_cls:
        mock_cls.return_value.get_current_session.return_value = {
            "active": False,
            "session_required": False,
            "agent_id": "agent-1",
        }
        with console.capture() as cap:
            cmd_status(argparse.Namespace())
        assert "Verified with backend" in cap.get()

    # 2. Backend unavailable
    with patch("packguard_agent.cli.PackGuardClient") as mock_cls:
        mock_cls.return_value.get_current_session.side_effect = APIError("Connection refused")
        with console.capture() as cap:
            cmd_status(argparse.Namespace())
        out = cap.get()
        assert "Stored locally (unverified" in out
        assert "backend unavailable" in out

    # 3. Invalid or revoked with backend detail
    with patch("packguard_agent.cli.PackGuardClient") as mock_cls:
        mock_cls.return_value.get_current_session.side_effect = UnauthorizedError(
            "Agent token has been revoked. Re-authenticate with: packguard login"
        )
        with console.capture() as cap:
            cmd_status(argparse.Namespace())
        out = cap.get()
        assert "Invalid or revoked:" in out
        assert "Agent token has been revoked" in out
