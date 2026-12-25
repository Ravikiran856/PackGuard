"""Configuration and secure credential storage for the PackGuard laptop agent."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Optional, Tuple

import keyring

logger = logging.getLogger(__name__)

KEYRING_SERVICE = "packguard"
KEYRING_TOKEN_KEY = "agent_token"
KEYRING_EMAIL_KEY = "user_email"
KEYRING_AGENT_ID_KEY = "agent_id"

_CONFIG_DIR = Path.home() / ".packguard"
_CREDENTIALS_FILE = _CONFIG_DIR / "credentials.json"
_CONFIG_FILE = _CONFIG_DIR / "config.json"
_SESSION_FILE = _CONFIG_DIR / "session.json"
_PROXY_CONFIG_FILE = _CONFIG_DIR / "proxy.json"
_PROXY_STATE_FILE = _CONFIG_DIR / "proxy_state.json"


def get_api_url() -> str:
    """Resolve backend URL from environment or config, defaulting to localhost."""
    url = os.environ.get("PACKGUARD_API_URL")
    if not url:
        if _CONFIG_FILE.exists():
            try:
                data = json.loads(_CONFIG_FILE.read_text(encoding="utf-8"))
                url = data.get("api_url")
            except Exception:
                pass
    if not url:
        url = "http://127.0.0.1:8000"
    return url.rstrip("/")


def set_api_url(url: str) -> None:
    """Persist custom API URL in ~/.packguard/config.json."""
    _CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    cfg = {}
    if _CONFIG_FILE.exists():
        try:
            cfg = json.loads(_CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            cfg = {}
    cfg["api_url"] = url.rstrip("/")
    _CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def get_credentials() -> Tuple[Optional[str], Optional[str]]:
    """Retrieve (agent_token, user_email). Tries OS keyring first, then file fallback."""
    token = None
    email = None
    try:
        token = keyring.get_password(KEYRING_SERVICE, KEYRING_TOKEN_KEY)
        email = keyring.get_password(KEYRING_SERVICE, KEYRING_EMAIL_KEY)
    except Exception as exc:
        logger.debug("Keyring access failed, trying fallback: %s", exc)

    if not token and _CREDENTIALS_FILE.exists():
        try:
            data = json.loads(_CREDENTIALS_FILE.read_text(encoding="utf-8"))
            token = data.get("agent_token")
            email = data.get("user_email")
        except Exception:
            pass

    return token, email


def set_credentials(token: str, email: str, agent_id: Optional[str] = None) -> None:
    """Store agent token in OS keychain, with ~/.packguard/credentials.json backup."""
    _CONFIG_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Store in OS Keychain
    try:
        keyring.set_password(KEYRING_SERVICE, KEYRING_TOKEN_KEY, token)
        keyring.set_password(KEYRING_SERVICE, KEYRING_EMAIL_KEY, email)
        if agent_id:
            keyring.set_password(KEYRING_SERVICE, KEYRING_AGENT_ID_KEY, agent_id)
    except Exception as exc:
        logger.warning("Could not persist to OS keyring: %s", exc)

    # 2. File fallback
    creds = {"agent_token": token, "user_email": email}
    if agent_id:
        creds["agent_id"] = agent_id
    _CREDENTIALS_FILE.write_text(json.dumps(creds, indent=2), encoding="utf-8")
    try:
        # Secure file permissions (POSIX)
        os.chmod(_CREDENTIALS_FILE, 0o600)
    except Exception:
        pass


def get_agent_id() -> Optional[str]:
    """Retrieve stored laptop agent_id if available."""
    try:
        aid = keyring.get_password(KEYRING_SERVICE, KEYRING_AGENT_ID_KEY)
        if aid:
            return aid
    except Exception:
        pass
    if _CREDENTIALS_FILE.exists():
        try:
            data = json.loads(_CREDENTIALS_FILE.read_text(encoding="utf-8"))
            return data.get("agent_id")
        except Exception:
            pass
    return None


def set_agent_id(agent_id: str) -> None:
    """Persist agent_id alongside existing credentials."""
    _CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        keyring.set_password(KEYRING_SERVICE, KEYRING_AGENT_ID_KEY, agent_id)
    except Exception:
        pass
    creds = {}
    if _CREDENTIALS_FILE.exists():
        try:
            creds = json.loads(_CREDENTIALS_FILE.read_text(encoding="utf-8"))
        except Exception:
            creds = {}
    creds["agent_id"] = agent_id
    _CREDENTIALS_FILE.write_text(json.dumps(creds, indent=2), encoding="utf-8")


def clear_credentials() -> None:
    """Remove stored token from keychain and file."""
    for key in (KEYRING_TOKEN_KEY, KEYRING_EMAIL_KEY, KEYRING_AGENT_ID_KEY):
        try:
            keyring.delete_password(KEYRING_SERVICE, key)
        except Exception:
            pass

    for f in (_CREDENTIALS_FILE, _SESSION_FILE):
        if f.exists():
            try:
                f.unlink()
            except Exception:
                pass


def is_session_required_configured() -> bool:
    """Check if local env or config enforces active phone sessions."""
    env_val = os.environ.get("PACKGUARD_SESSION_REQUIRED")
    if env_val is not None:
        return env_val.strip().lower() in ("1", "true", "yes", "on")
    if _CONFIG_FILE.exists():
        try:
            cfg = json.loads(_CONFIG_FILE.read_text(encoding="utf-8"))
            return bool(cfg.get("session_required", False))
        except Exception:
            pass
    return False


def set_session_required_cached(required: bool) -> None:
    """Cache backend's session_required policy locally for offline fail-closed enforcement."""
    _CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    cfg = {}
    if _CONFIG_FILE.exists():
        try:
            cfg = json.loads(_CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            cfg = {}
    if cfg.get("session_required") == required:
        return
    cfg["session_required"] = bool(required)
    _CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def get_cached_session() -> Optional[dict]:
    """Read cached session JWT payload from ~/.packguard/session.json."""
    if not _SESSION_FILE.exists():
        return None
    try:
        return json.loads(_SESSION_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_cached_session(data: dict) -> None:
    """Persist verified session JWT and public verification key locally."""
    _CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    _SESSION_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(_SESSION_FILE, 0o600)
    except Exception:
        pass


def clear_cached_session() -> None:
    """Immediately delete cached session token (e.g., on kill switch or expiry)."""
    if _SESSION_FILE.exists():
        try:
            _SESSION_FILE.unlink()
        except Exception:
            pass


def get_proxy_port() -> int:
    env_port = os.environ.get("PACKGUARD_PROXY_PORT")
    if env_port:
        try:
            return int(env_port)
        except ValueError:
            pass
    if _PROXY_CONFIG_FILE.exists():
        try:
            data = json.loads(_PROXY_CONFIG_FILE.read_text(encoding="utf-8"))
            return int(data.get("port", 8765))
        except Exception:
            pass
    return 8765


def get_upstream_simple_url() -> str:
    url = os.environ.get("PACKGUARD_PYPI_SIMPLE_URL")
    if url:
        return url.rstrip("/")
    return "https://pypi.org/simple"


def get_or_create_proxy_token() -> str:
    """Return persistent local proxy token (stored with 0600 permissions)."""
    import secrets

    _CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if _PROXY_CONFIG_FILE.exists():
        try:
            data = json.loads(_PROXY_CONFIG_FILE.read_text(encoding="utf-8"))
            tok = data.get("token")
            if tok:
                return str(tok)
        except Exception:
            pass

    tok = secrets.token_urlsafe(24)
    _PROXY_CONFIG_FILE.write_text(json.dumps({"token": tok, "port": get_proxy_port()}, indent=2), encoding="utf-8")
    try:
        os.chmod(_PROXY_CONFIG_FILE, 0o600)
    except Exception:
        pass
    return tok
