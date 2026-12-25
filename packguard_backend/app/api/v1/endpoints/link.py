"""Device linking endpoints (6-digit code flow, like GitHub CLI)."""

from __future__ import annotations

import logging
import secrets
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.core.config import Settings, get_settings
from app.core.rate_limit import limiter, user_or_agent_key
from app.core.security import hash_token
from app.deps import CurrentUser, get_firebase_service
from app.schemas.link import (
    LinkConfirmRequest,
    LinkConfirmResponse,
    LinkPollResponse,
    LinkStartRequest,
    LinkStartResponse,
)
from app.services.firebase_service import FirebaseService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/link", tags=["linking"])


def _generate_user_code() -> str:
    """Generate human-friendly 6-digit user code formatted as XXX-XXX."""
    part1 = secrets.randbelow(900) + 100
    part2 = secrets.randbelow(900) + 100
    return f"{part1}-{part2}"


@router.post("/start", response_model=LinkStartResponse, status_code=status.HTTP_200_OK)
@limiter.limit("10/minute")
async def link_start(
    request: Request,
    body: LinkStartRequest,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> LinkStartResponse:
    """
    Start laptop linking.
    Generates a secret device_code (held by laptop) and a 6-digit user_code
    shown to the user to enter into their phone.
    Stores only the SHA-256 hash of device_code.
    """
    device_code = secrets.token_urlsafe(36)
    device_code_hash = hash_token(device_code)
    user_code = _generate_user_code()

    await firebase.create_link_request(
        hostname=body.hostname,
        os_name=body.os,
        device_code_hash=device_code_hash,
        user_code=user_code,
        expires_in=settings.link_code_expire_seconds,
        public_key=body.public_key,
        key_id=body.key_id,
    )

    logger.info("Created link request for hostname=%s (user_code=%s)", body.hostname, user_code)
    return LinkStartResponse(
        device_code=device_code,
        user_code=user_code,
        expires_in=settings.link_code_expire_seconds,
        interval=settings.link_poll_interval,
    )


@router.get("/poll", response_model=LinkPollResponse, status_code=status.HTTP_200_OK)
@limiter.limit("60/minute")
async def link_poll(
    request: Request,
    device_code: Annotated[str, Query(description="Secret device polling token")],
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
) -> LinkPollResponse:
    """
    Polled by laptop every 2 seconds.
    When approved on phone, returns the live agent_token exactly ONCE.
    """
    device_code_hash = hash_token(device_code.strip())
    doc_before = await firebase.get_link_request_by_device_code_hash(device_code_hash)
    agent_id = doc_before.get("agentId") if doc_before else None
    link_status, agent_token, user_email = await firebase.consume_link_request_token(device_code_hash)

    return LinkPollResponse(
        status=link_status,
        agent_token=agent_token,
        user_email=user_email,
        agent_id=agent_id if link_status == "approved" else None,
    )


@router.post("/confirm", response_model=LinkConfirmResponse, status_code=status.HTTP_200_OK)
@limiter.limit("10/minute", key_func=user_or_agent_key)
async def link_confirm(
    request: Request,
    body: LinkConfirmRequest,
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> LinkConfirmResponse:
    """
    Confirmed by phone app with Firebase Auth.
    Enforces maximum 5 wrong attempts before temporary lockout.
    Generates pg_live_... agent token and binds agent to user account.
    """
    # 1. Check lockout
    if await firebase.check_confirm_lockout(
        user.uid,
        max_attempts=settings.max_confirm_attempts,
        lockout_minutes=settings.lockout_minutes,
    ):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many wrong confirmation attempts. Account locked out for {settings.lockout_minutes} minutes.",
        )

    # 2. Check user code
    pending = await firebase.get_link_request_by_user_code(body.user_code)
    if not pending or pending.get("status") != "pending":
        await firebase.record_confirm_attempt(
            user.uid,
            success=False,
            max_attempts=settings.max_confirm_attempts,
            lockout_minutes=settings.lockout_minutes,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid, expired, or already-confirmed link code",
        )

    # Successful match: reset attempt count
    await firebase.record_confirm_attempt(user.uid, success=True)

    # 3. Create agent record & live token
    import uuid
    agent_id = str(uuid.uuid4())
    raw_agent_token = f"pg_live_{secrets.token_urlsafe(36)}"
    token_hash = hash_token(raw_agent_token)

    hostname = pending.get("hostname", "laptop")
    os_name = pending.get("os", "unknown")

    await firebase.create_agent(
        agent_id=agent_id,
        uid=user.uid,
        hostname=hostname,
        os_name=os_name,
        token_hash=token_hash,
        public_key=pending.get("publicKey"),
        key_id=pending.get("keyId"),
    )

    # 4. Bind pending request so laptop poll can pick up token once
    await firebase.approve_link_request(
        user_code=body.user_code,
        uid=user.uid,
        user_email=user.email or f"{user.uid}@packguard.local",
        agent_id=agent_id,
        agent_token=raw_agent_token,
    )

    logger.info("Successfully linked laptop %s (agent_id=%s) to user %s", hostname, agent_id, user.uid)
    return LinkConfirmResponse(
        status="approved",
        agent_id=agent_id,
        hostname=hostname,
        message=f"Successfully linked {hostname}",
    )
