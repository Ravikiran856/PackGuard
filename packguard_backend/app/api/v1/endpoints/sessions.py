"""Session management endpoints (open-the-app-first install authorization)."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.config import Settings, get_settings
from app.core.jwt_tokens import create_session_jwt, get_verify_key_b64
from app.deps import CurrentAgent, CurrentUser, get_firebase_service
from app.schemas.session import (
    DURATION_SECONDS_MAP,
    CurrentSessionResponse,
    SessionCreateRequest,
    SessionListResponse,
    SessionResponse,
)
from app.services.event_broker import agent_event_broker
from app.services.firebase_service import FirebaseService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/sessions", tags=["sessions"])


def _iso(val: Any) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, datetime):
        if val.tzinfo is None:
            val = val.replace(tzinfo=timezone.utc)
        return val.isoformat()
    return str(val)


def _to_session_response(doc: Dict[str, Any], verify_key: str) -> SessionResponse:
    ended_at = doc.get("ended_at")
    ended_by = doc.get("ended_by")
    if ended_at is not None:
        st = "expired" if ended_by == "expired" else "ended"
    else:
        st = "active"
    return SessionResponse(
        session_id=doc["session_id"],
        agent_id=doc["agent_id"],
        uid=doc["uid"],
        started_at=_iso(doc.get("started_at")) or "",
        expires_at=_iso(doc.get("expires_at")) or "",
        ended_at=_iso(ended_at),
        ended_by=ended_by,
        token=doc.get("token", ""),
        verify_key=verify_key,
        status=st,
    )


@router.post("", response_model=SessionResponse, status_code=status.HTTP_201_CREATED)
async def create_session(
    body: SessionCreateRequest,
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> SessionResponse:
    """
    Start a time-boxed session for a linked laptop agent (phone Firebase auth).
    Issues an EdDSA-signed JWT bound to agent_id with exp claim.
    """
    duration_seconds = DURATION_SECONDS_MAP.get(body.duration)
    if duration_seconds is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported duration; use 30m, 1h, 4h, or 8h",
        )
    user_policy = await firebase.get_user_policy(user.uid, settings)
    policy_max_seconds = DURATION_SECONDS_MAP.get(
        str(user_policy.get("max_session", "8h")), settings.session_max_duration_seconds
    )
    effective_max = min(settings.session_max_duration_seconds, policy_max_seconds)
    if duration_seconds > effective_max:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Requested duration ({body.duration}) exceeds max allowed ({effective_max}s)",
        )

    agent = await firebase.get_agent(body.agent_id)
    if not agent or agent.get("uid") != user.uid:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Linked agent not found for current user",
        )
    if agent.get("revoked", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent has been revoked and cannot start a session",
        )

    # End any existing active sessions for this agent cleanly before opening a new one
    await firebase.end_all_agent_sessions(body.agent_id, ended_by="replaced")

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=duration_seconds)
    session_id = str(uuid.uuid4())

    token, verify_key = create_session_jwt(
        session_id=session_id,
        agent_id=body.agent_id,
        uid=user.uid,
        started_at=now,
        expires_at=expires_at,
        settings=settings,
    )

    doc = await firebase.create_session(
        session_id=session_id,
        agent_id=body.agent_id,
        uid=user.uid,
        started_at=now,
        expires_at=expires_at,
        token=token,
    )

    await agent_event_broker.publish(
        body.agent_id,
        "session_started",
        {
            "session_id": session_id,
            "agent_id": body.agent_id,
            "started_at": now.isoformat(),
            "expires_at": expires_at.isoformat(),
            "token": token,
            "verify_key": verify_key,
        },
    )

    await firebase.append_audit_log(
        user.uid,
        "session_started",
        agent_id=body.agent_id,
        hostname=agent.get("hostname"),
        verdict="ALLOW",
        actor=user.uid,
        details={"session_id": session_id, "duration": body.duration},
    )

    logger.info(
        "Started session %s for agent %s (uid=%s, duration=%s)",
        session_id,
        body.agent_id,
        user.uid,
        body.duration,
    )
    return _to_session_response(doc, verify_key)


@router.get("", response_model=SessionListResponse, status_code=status.HTTP_200_OK)
async def list_active_sessions(
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> SessionListResponse:
    """List active non-expired sessions owned by the current phone user."""
    verify_key = get_verify_key_b64(settings)
    rows = await firebase.list_active_sessions_for_user(user.uid)
    return SessionListResponse(
        sessions=[_to_session_response(row, verify_key) for row in rows]
    )


@router.delete("/{session_id}", status_code=status.HTTP_200_OK)
async def end_session(
    session_id: str,
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    kill_switch: Annotated[bool, Query(description="Set true for emergency kill switch")] = False,
) -> Dict[str, Any]:
    """End an active session immediately or trigger the emergency kill switch."""
    sess = await firebase.get_session(session_id)
    if not sess or sess.get("uid") != user.uid:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found for current user",
        )

    ended_by = "kill_switch" if kill_switch else "user"
    updated = await firebase.end_session(session_id, ended_by=ended_by)
    agent_id = sess["agent_id"]

    # If kill switch requested, ensure no lingering active session remains for this agent
    if kill_switch:
        await firebase.end_all_agent_sessions(agent_id, ended_by="kill_switch")

    ended_at_iso = _iso((updated or {}).get("ended_at")) or datetime.now(timezone.utc).isoformat()
    await agent_event_broker.publish(
        agent_id,
        "session_ended",
        {
            "session_id": session_id,
            "agent_id": agent_id,
            "ended_by": ended_by,
            "ended_at": ended_at_iso,
        },
    )

    agent = await firebase.get_agent(agent_id)
    await firebase.append_audit_log(
        user.uid,
        "session_ended",
        agent_id=agent_id,
        hostname=(agent or {}).get("hostname"),
        verdict="BLOCK" if kill_switch else "ENDED",
        actor=user.uid,
        details={"session_id": session_id, "ended_by": ended_by, "kill_switch": kill_switch},
    )

    logger.info("Ended session %s (agent=%s, ended_by=%s)", session_id, agent_id, ended_by)
    return {
        "status": "ended",
        "session_id": session_id,
        "agent_id": agent_id,
        "ended_by": ended_by,
        "ended_at": ended_at_iso,
    }


@router.get("/current", response_model=CurrentSessionResponse, status_code=status.HTTP_200_OK)
async def get_current_session(
    agent: CurrentAgent,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> CurrentSessionResponse:
    """Return active session status and signed JWT for the calling laptop agent."""
    verify_key = get_verify_key_b64(settings)
    sess = await firebase.get_active_session_for_agent(agent.agent_id)
    if not sess:
        return CurrentSessionResponse(
            active=False,
            session_id=None,
            agent_id=agent.agent_id,
            expires_at=None,
            token=None,
            verify_key=verify_key,
            session_required=bool(getattr(settings, "session_required", False)),
        )

    return CurrentSessionResponse(
        active=True,
        session_id=sess["session_id"],
        agent_id=agent.agent_id,
        expires_at=_iso(sess.get("expires_at")),
        token=sess.get("token"),
        verify_key=verify_key,
        session_required=bool(getattr(settings, "session_required", False)),
    )
