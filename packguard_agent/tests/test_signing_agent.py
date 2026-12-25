"""Tests for Phase 2 Step (e): Agent Ed25519 keypair storage in keychain & request signing."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from packguard_agent.client import PackGuardClient
from packguard_agent.jwt_verify import b64u_decode, ed25519_verify
from packguard_agent.signing import get_or_create_signing_keypair, sign_request_headers


@pytest.fixture
def isolated_signing_env(tmp_path, monkeypatch):
    store: dict[tuple[str, str], str] = {}

    def _set_pw(svc, key, val):
        store[(svc, key)] = val

    def _get_pw(svc, key):
        return store.get((svc, key))

    monkeypatch.setattr("packguard_agent.config._CONFIG_DIR", tmp_path)
    monkeypatch.setattr("packguard_agent.config._CREDENTIALS_FILE", tmp_path / "credentials.json")
    monkeypatch.setattr("packguard_agent.config._CONFIG_FILE", tmp_path / "config.json")
    monkeypatch.setattr("packguard_agent.config._SESSION_FILE", tmp_path / "session.json")
    monkeypatch.setattr("packguard_agent.signing.keyring.set_password", _set_pw)
    monkeypatch.setattr("packguard_agent.signing.keyring.get_password", _get_pw)
    return store, tmp_path


def test_keypair_generated_on_first_run_and_stored_in_keyring(isolated_signing_env):
    store, _ = isolated_signing_env
    kp1 = get_or_create_signing_keypair()
    kp2 = get_or_create_signing_keypair()

    assert kp1.key_id == kp2.key_id
    assert kp1.public_key_b64 == kp2.public_key_b64
    assert kp1.private_seed == kp2.private_seed
    assert ("packguard", "ed25519_private_key") in store

    body = b'{"requested":["requests"]}'
    hdrs = sign_request_headers(body, keypair=kp1, timestamp="1700000000", nonce="n123")
    canonical = b"1700000000.n123." + body
    assert ed25519_verify(
        b64u_decode(kp1.public_key_b64),
        canonical,
        b64u_decode(hdrs["X-PackGuard-Signature"]),
    )


def test_client_registers_public_key_and_signs_requests(isolated_signing_env):
    client = PackGuardClient("http://127.0.0.1:8000")
    mock_resp = MagicMock(status_code=200)
    mock_resp.json.return_value = {"device_code": "dc", "user_code": "123-456"}

    with patch.object(client.session, "post", return_value=mock_resp) as mock_post:
        client.link_start("my-laptop", "Windows")
        sent_json = mock_post.call_args.kwargs["json"]
        assert "public_key" in sent_json and sent_json["public_key"]
        assert "key_id" in sent_json and sent_json["key_id"].startswith("ed25519:")

    mock_batch_resp = MagicMock(status_code=200)
    mock_batch_resp.json.return_value = {"install_id": "i1", "verdict": "ALLOW", "items": []}
    with patch.object(client.session, "post", return_value=mock_batch_resp) as mock_post:
        client.evaluate_batch(
            requested=["six"],
            items=[{"name": "six", "version": "1.16.0", "sha256": "abc", "filename": "six.whl"}],
            token="pg_live_abc",
        )
        hdrs = mock_post.call_args.kwargs["headers"]
        data = mock_post.call_args.kwargs["data"]
        kp = get_or_create_signing_keypair()
        assert hdrs["X-PackGuard-Key-Id"] == kp.key_id
        msg = f"{hdrs['X-PackGuard-Timestamp']}.{hdrs['X-PackGuard-Nonce']}.".encode() + data
        assert ed25519_verify(
            b64u_decode(kp.public_key_b64),
            msg,
            b64u_decode(hdrs["X-PackGuard-Signature"]),
        )
