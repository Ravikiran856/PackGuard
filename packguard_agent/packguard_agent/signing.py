"""Ed25519 per-device request signing for PackGuard laptop agent."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass
from typing import Dict, Optional

import keyring

from packguard_agent import config as agent_config
from packguard_agent.jwt_verify import (
    b64u_decode,
    b64u_encode,
    ed25519_public_key,
    ed25519_sign,
)

KEYRING_SIGN_PRIV = "ed25519_private_key"
KEYRING_SIGN_PUB = "ed25519_public_key"
KEYRING_SIGN_KID = "ed25519_key_id"


def _signing_key_file():
    return agent_config._CONFIG_DIR / "signing_key.json"


@dataclass
class AgentSigningKeypair:
    key_id: str
    public_key_b64: str
    private_seed: bytes


def derive_key_id(public_key_bytes: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public_key_bytes).hexdigest()[:16]


def get_or_create_signing_keypair() -> AgentSigningKeypair:
    """
    Load Ed25519 keypair from OS keychain (or ~/.packguard/signing_key.json fallback),
    generating a fresh keypair on first run.
    """
    priv_b64: Optional[str] = None
    pub_b64: Optional[str] = None
    key_id: Optional[str] = None

    try:
        priv_b64 = keyring.get_password(agent_config.KEYRING_SERVICE, KEYRING_SIGN_PRIV)
        pub_b64 = keyring.get_password(agent_config.KEYRING_SERVICE, KEYRING_SIGN_PUB)
        key_id = keyring.get_password(agent_config.KEYRING_SERVICE, KEYRING_SIGN_KID)
    except Exception:
        pass

    key_file = _signing_key_file()
    if (not priv_b64 or not pub_b64) and key_file.exists():
        try:
            data = json.loads(key_file.read_text(encoding="utf-8"))
            priv_b64 = data.get("private_key")
            pub_b64 = data.get("public_key")
            key_id = data.get("key_id")
        except Exception:
            pass

    if priv_b64:
        try:
            seed = b64u_decode(priv_b64)
            if len(seed) == 32:
                pk_bytes = ed25519_public_key(seed)
                return AgentSigningKeypair(
                    key_id=key_id or derive_key_id(pk_bytes),
                    public_key_b64=pub_b64 or b64u_encode(pk_bytes),
                    private_seed=seed,
                )
        except Exception:
            pass

    # First run: generate new Ed25519 keypair
    seed = secrets.token_bytes(32)
    pk_bytes = ed25519_public_key(seed)
    priv_b64 = b64u_encode(seed)
    pub_b64 = b64u_encode(pk_bytes)
    key_id = derive_key_id(pk_bytes)

    try:
        keyring.set_password(agent_config.KEYRING_SERVICE, KEYRING_SIGN_PRIV, priv_b64)
        keyring.set_password(agent_config.KEYRING_SERVICE, KEYRING_SIGN_PUB, pub_b64)
        keyring.set_password(agent_config.KEYRING_SERVICE, KEYRING_SIGN_KID, key_id)
    except Exception:
        pass

    try:
        key_file.parent.mkdir(parents=True, exist_ok=True)
        key_file.write_text(
            json.dumps(
                {
                    "key_id": key_id,
                    "public_key": pub_b64,
                    "private_key": priv_b64,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        os.chmod(key_file, 0o600)
    except Exception:
        pass

    return AgentSigningKeypair(key_id=key_id, public_key_b64=pub_b64, private_seed=seed)


def sign_request_headers(
    body_bytes: bytes = b"",
    *,
    keypair: Optional[AgentSigningKeypair] = None,
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    """Produce Ed25519 authentication headers over timestamp, nonce, and exact body bytes."""
    kp = keypair or get_or_create_signing_keypair()
    ts_str = str(timestamp if timestamp is not None else int(time.time()))
    nonce_str = nonce or secrets.token_urlsafe(16)
    canonical_msg = f"{ts_str}.{nonce_str}.".encode("utf-8") + body_bytes
    sig_bytes = ed25519_sign(kp.private_seed, canonical_msg)
    return {
        "X-PackGuard-Key-Id": kp.key_id,
        "X-PackGuard-Timestamp": ts_str,
        "X-PackGuard-Nonce": nonce_str,
        "X-PackGuard-Signature": b64u_encode(sig_bytes),
    }
