"""
Rate limiting via slowapi (per-IP and per-user/agent).
"""

from __future__ import annotations

import hashlib

from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address


def user_or_agent_key(request: Request) -> str:
    """
    Rate-limit key preferring authenticated user/agent identity over raw IP:
      1. X-PackGuard-Key-Id header (Ed25519 agent)
      2. SHA-256 prefix of Authorization Bearer token (Firebase user or agent)
      3. Client IP fallback
    """
    key_id = (request.headers.get("X-PackGuard-Key-Id") or "").strip()
    if key_id:
        return f"agent:{key_id}"
    auth = (request.headers.get("Authorization") or "").strip()
    if auth:
        digest = hashlib.sha256(auth.encode("utf-8")).hexdigest()[:16]
        return f"auth:{digest}"
    return f"ip:{get_remote_address(request)}"


limiter = Limiter(key_func=get_remote_address)
