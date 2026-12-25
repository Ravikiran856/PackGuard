"""Per-user security policy endpoints (GET/PUT /v1/policy)."""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.core.config import Settings, get_settings
from app.deps import CurrentUser, get_firebase_service
from app.schemas.policy import PolicySettings, PolicyUpdateRequest
from app.services.firebase_service import FirebaseService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/policy", tags=["policy"])


@router.get("", response_model=PolicySettings, status_code=status.HTTP_200_OK)
async def get_policy(
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> PolicySettings:
    """Return the authenticated user's effective policy (falling back to server defaults)."""
    data = await firebase.get_user_policy(user.uid, settings)
    return PolicySettings(**data)


@router.put("", response_model=PolicySettings, status_code=status.HTTP_200_OK)
async def update_policy(
    body: PolicyUpdateRequest,
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> PolicySettings:
    """Update the authenticated user's security policy and append an audit log entry."""
    updates = body.model_dump(exclude_none=True)
    updated = await firebase.upsert_user_policy(user.uid, updates, settings)
    await firebase.append_audit_log(
        user.uid,
        "policy_updated",
        verdict="ALLOW",
        actor=user.uid,
        details={
            "threshold": updated["threshold"],
            "mode": updated["mode"],
            "fail_mode": updated["fail_mode"],
            "max_session": updated["max_session"],
            "allowlist_count": len(updated.get("allowlist", [])),
            "denylist_count": len(updated.get("denylist", [])),
        },
    )
    logger.info("Updated security policy for user %s (threshold=%.1f, mode=%s)", user.uid, updated["threshold"], updated["mode"])
    return PolicySettings(**updated)
