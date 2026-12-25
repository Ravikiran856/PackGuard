"""Firebase ID-token verification and auth dependencies."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import time
from typing import Annotated, Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import Settings, get_settings
from app.core.jwt_tokens import b64u_decode, ed25519_verify

_bearer = HTTPBearer(auto_error=False)
_firebase_initialized = False


@dataclass
class AuthenticatedUser:
    uid: str
    email: Optional[str] = None
    display_name: Optional[str] = None


def _init_firebase(settings: Settings) -> None:
    global _firebase_initialized
    if _firebase_initialized:
        return
    if not settings.firebase_credentials_path:
        return
    import firebase_admin
    from firebase_admin import credentials

    if not firebase_admin._apps:
        cred = credentials.Certificate(settings.firebase_credentials_path)
        firebase_admin.initialize_app(cred, {"projectId": settings.firebase_project_id})
    _firebase_initialized = True


async def verify_firebase_token(
    token: str,
    settings: Settings,
) -> AuthenticatedUser:
    """Verify a Firebase ID token and return the authenticated user."""
    if settings.allow_dev_auth_bypass and token.startswith("dev:"):
        parts = token.split(":", 2)
        uid = parts[1] if len(parts) > 1 else "dev-user"
        email = parts[2] if len(parts) > 2 else f"{uid}@dev.local"
        return AuthenticatedUser(uid=uid, email=email, display_name="Dev User")

    _init_firebase(settings)
    if not settings.firebase_credentials_path:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Firebase credentials not configured on server",
        )

    from firebase_admin import auth

    try:
        decoded = auth.verify_id_token(token)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired Firebase token: {exc}",
        ) from exc

    return AuthenticatedUser(
        uid=decoded["uid"],
        email=decoded.get("email"),
        display_name=decoded.get("name"),
    )


async def get_current_user(
    credentials: Annotated[Optional[HTTPAuthorizationCredentials], Depends(_bearer)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthenticatedUser:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization Bearer token",
        )
    return await verify_firebase_token(credentials.credentials, settings)


@dataclass
class AuthenticatedAgent:
    uid: str
    agent_id: str
    hostname: str
    os: str


def hash_token(token: str) -> str:
    """Compute SHA-256 hex digest of a token/secret string."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


async def get_current_agent(
    request: Request,
    credentials: Annotated[Optional[HTTPAuthorizationCredentials], Depends(_bearer)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthenticatedAgent:
    from app.deps import get_firebase_service
    firebase = get_firebase_service()

    key_id = request.headers.get("X-PackGuard-Key-Id")
    ts_header = request.headers.get("X-PackGuard-Timestamp")
    nonce = request.headers.get("X-PackGuard-Nonce")
    sig_b64 = request.headers.get("X-PackGuard-Signature")

    has_any_sig_header = any(v is not None for v in (key_id, ts_header, nonce, sig_b64))
    agent: Optional[dict] = None

    if has_any_sig_header:
        # Strict Ed25519 signed request authentication (no downgrade to Bearer on failure!)
        if not (key_id and ts_header and nonce and sig_b64):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incomplete request signature headers",
            )

        try:
            ts_val = float(ts_header)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid X-PackGuard-Timestamp header",
            ) from exc

        max_skew = float(getattr(settings, "request_signature_max_skew_seconds", 300))
        if abs(time.time() - ts_val) > max_skew:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Stale request timestamp rejected",
            )

        # If both a pg_live_ Bearer token and Ed25519 signature headers are sent,
        # prefer the exact agent record bound to that token when its keyId matches,
        # avoiding collisions if an older revoked agent shared the same keypair.
        if credentials and credentials.credentials:
            bearer_tok = credentials.credentials.strip()
            if bearer_tok.startswith("pg_live_"):
                by_tok = await firebase.get_agent_by_token_hash(hash_token(bearer_tok))
                if by_tok and by_tok.get("keyId") == key_id:
                    agent = by_tok
        if agent is None:
            agent = await firebase.get_agent_by_key_id(key_id)
        if not agent or not agent.get("publicKey"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unknown signing key_id",
            )

        if agent.get("revoked", False):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Agent has been revoked. Re-authenticate with: packguard login",
            )

        # Verify signature BEFORE consuming nonce or after checking timestamp so attackers
        # cannot exhaust arbitrary nonces with invalid signatures
        raw_body = await request.body()
        canonical_msg = f"{ts_header}.{nonce}.".encode("utf-8") + raw_body
        try:
            pk_bytes = b64u_decode(agent["publicKey"])
            sig_bytes = b64u_decode(sig_b64)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Malformed Ed25519 signature encoding",
            ) from exc

        if not ed25519_verify(pk_bytes, canonical_msg, sig_bytes):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Ed25519 request signature",
            )

        # Reject replayed nonces
        nonce_fresh = await firebase.check_and_store_nonce(
            key_id, nonce, ttl_seconds=int(max_skew * 2)
        )
        if not nonce_fresh:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Replayed request nonce rejected",
            )
    else:
        # Phase 1 Bearer token fallback (controlled by ALLOW_BEARER_AGENT_FALLBACK)
        if not getattr(settings, "allow_bearer_agent_fallback", True):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Ed25519 signed request headers required",
            )

        if credentials is None or not credentials.credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Authorization Bearer token",
            )
        token = credentials.credentials.strip()
        if not token.startswith("pg_live_"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid agent token format (must start with pg_live_)",
            )

        token_hash = hash_token(token)
        agent = await firebase.get_agent_by_token_hash(token_hash)
        if not agent:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Agent token not recognized or expired",
            )
        if agent.get("revoked", False):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Agent token has been revoked. Re-authenticate with: packguard login",
            )

    await firebase.touch_agent_last_seen(agent["agentId"])
    return AuthenticatedAgent(
        uid=agent["uid"],
        agent_id=agent["agentId"],
        hostname=agent.get("hostname", "unknown"),
        os=agent.get("os", "unknown"),
    )
