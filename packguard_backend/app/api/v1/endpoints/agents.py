"""Endpoints for phone user to manage linked laptop agents."""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status

from app.deps import CurrentUser, get_firebase_service
from app.schemas.agent import AgentItem, AgentListResponse
from app.services.firebase_service import FirebaseService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/agents", tags=["agents"])


def _format_time(val) -> str:
    from datetime import datetime
    if isinstance(val, datetime):
        return val.isoformat()
    return str(val) if val else ""


@router.get("", response_model=AgentListResponse, status_code=status.HTTP_200_OK)
async def list_agents(
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
) -> AgentListResponse:
    """List all laptop agents linked to the current user."""
    raw_agents = await firebase.list_user_agents(user.uid)
    items = [
        AgentItem(
            agent_id=a["agentId"],
            hostname=a.get("hostname", "laptop"),
            os=a.get("os", "unknown"),
            created_at=_format_time(a.get("createdAt")),
            last_seen=_format_time(a.get("lastSeen")),
            revoked=bool(a.get("revoked", False)),
        )
        for a in raw_agents
    ]
    return AgentListResponse(agents=items)


@router.delete("/{agent_id}", status_code=status.HTTP_200_OK)
async def revoke_agent(
    agent_id: str,
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
) -> dict:
    """Revoke a laptop agent. Its token will be immediately rejected on subsequent requests."""
    agent = await firebase.get_agent(agent_id)
    success = await firebase.revoke_agent(user.uid, agent_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found or not owned by current user",
        )
    await firebase.append_audit_log(
        user.uid,
        "agent_revoked",
        agent_id=agent_id,
        hostname=(agent or {}).get("hostname"),
        verdict="REVOKED",
        actor=user.uid,
        details={"os": (agent or {}).get("os")},
    )
    logger.info("Revoked agent %s by user %s", agent_id, user.uid)
    return {"status": "revoked", "agent_id": agent_id, "message": "Laptop agent revoked"}
