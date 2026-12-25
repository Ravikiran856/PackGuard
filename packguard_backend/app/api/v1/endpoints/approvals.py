"""Phone approval & FCM token registration endpoints for POLICY_MODE=approval."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Annotated, Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.deps import CurrentUser, get_firebase_service
from app.schemas.approval import (
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalItemResponse,
    ApprovalListResponse,
    FcmTokenRegisterRequest,
    FcmTokenRegisterResponse,
)
from app.services.event_broker import agent_event_broker
from app.services.firebase_service import FirebaseService

logger = logging.getLogger(__name__)

router = APIRouter(tags=["approvals"])


def _iso(val: Any) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, datetime):
        if val.tzinfo is None:
            val = val.replace(tzinfo=timezone.utc)
        return val.isoformat()
    return str(val)


def _to_response(doc: Dict[str, Any]) -> ApprovalItemResponse:
    return ApprovalItemResponse(
        approval_id=doc["approval_id"],
        install_id=doc["install_id"],
        agent_id=doc["agent_id"],
        uid=doc["uid"],
        name=doc["name"],
        version=doc["version"],
        sha256=doc["sha256"],
        filename=doc.get("filename"),
        parent=doc.get("parent"),
        dependency_path=list(doc.get("dependency_path") or []),
        hostname=doc.get("hostname"),
        score=float(doc.get("score", 0.0)),
        top_findings=list(doc.get("top_findings") or []),
        reasons=list(doc.get("reasons") or []),
        status=doc.get("status", "pending"),
        requested_at=_iso(doc.get("requested_at")) or "",
        expires_at=_iso(doc.get("expires_at")) or "",
        decided_at=_iso(doc.get("decided_at")),
        decided_by=doc.get("decided_by"),
    )


async def recompute_install_verdict(
    firebase: FirebaseService,
    uid: str,
    install_id: str,
    agent_id: str,
) -> str:
    """Recompute install overall verdict across all approval items & emit decision_ready if terminal."""
    approvals = await firebase.list_approvals_for_install(install_id)
    install_doc = await firebase.get_install(uid, install_id)
    item_updates: Dict[str, str] = {}

    has_block = False
    if install_doc:
        for it in install_doc.get("items", []):
            if it.get("verdict") == "BLOCK" and not it.get("approval_id"):
                has_block = True

    has_denied = False
    has_pending = False
    for a in approvals:
        st = a.get("status")
        if st == "approved":
            item_updates[a["approval_id"]] = "ALLOW"
        elif st == "denied":
            item_updates[a["approval_id"]] = "BLOCK"
            has_denied = True
        else:
            has_pending = True

    if has_block or has_denied:
        overall = "BLOCK"
    elif has_pending:
        overall = "PENDING_APPROVAL"
    else:
        overall = "ALLOW"

    await firebase.update_install_verdict(uid, install_id, overall, item_updates=item_updates)

    if overall in ("ALLOW", "BLOCK"):
        await agent_event_broker.publish(
            agent_id,
            "decision_ready",
            {
                "install_id": install_id,
                "verdict": overall,
                "approvals": [
                    {
                        "approval_id": a["approval_id"],
                        "name": a["name"],
                        "version": a["version"],
                        "sha256": a["sha256"],
                        "status": a["status"],
                        "decided_by": a.get("decided_by"),
                    }
                    for a in approvals
                ],
            },
        )
    return overall


@router.post(
    "/devices/fcm",
    response_model=FcmTokenRegisterResponse,
    status_code=status.HTTP_200_OK,
)
async def register_fcm_token(
    body: FcmTokenRegisterRequest,
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
) -> FcmTokenRegisterResponse:
    """Register or update an FCM device push token for the authenticated phone user."""
    count = await firebase.register_fcm_token(
        uid=user.uid,
        fcm_token=body.fcm_token,
        device_name=body.device_name,
        platform=body.platform or "android",
    )
    logger.info("Registered FCM token for user %s (total=%d)", user.uid, count)
    return FcmTokenRegisterResponse(status="registered", token_count=count)


@router.get(
    "/approvals",
    response_model=ApprovalListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_approvals(
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    status_filter: Annotated[Optional[str], Query(alias="status")] = None,
) -> ApprovalListResponse:
    """List approval requests for the authenticated phone user (optionally filtered by status)."""
    rows = await firebase.list_approvals(user.uid, status_filter=status_filter)
    return ApprovalListResponse(approvals=[_to_response(r) for r in rows])


@router.get(
    "/approvals/{approval_id}",
    response_model=ApprovalItemResponse,
    status_code=status.HTTP_200_OK,
)
async def get_approval(
    approval_id: str,
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
) -> ApprovalItemResponse:
    """Fetch a single approval request details (for phone notification deep-link sheet)."""
    doc = await firebase.get_approval(approval_id)
    if not doc or doc.get("uid") != user.uid:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval request not found",
        )
    return _to_response(doc)


@router.post(
    "/approvals/{approval_id}",
    response_model=ApprovalDecisionResponse,
    status_code=status.HTTP_200_OK,
)
async def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
) -> ApprovalDecisionResponse:
    """Approve or deny a pending package installation from the user's phone."""
    doc = await firebase.get_approval(approval_id)
    if not doc or doc.get("uid") != user.uid:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval request not found",
        )

    # Hard guard: high risk (>= 60) or hard-rule items can NEVER be approved
    if body.decision == "approve" and (
        float(doc.get("score", 0.0)) >= 60.0 or doc.get("approvable") is False
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="High-risk or hard-rule blocked packages cannot be approved",
        )

    if doc.get("status") != "pending":
        if doc.get("decided_by") == "timeout":
            overall = await recompute_install_verdict(
                firebase, user.uid, doc["install_id"], doc["agent_id"]
            )
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Approval request expired and defaulted to DENY",
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval already decided ({doc.get('status')})",
        )

    new_status = "approved" if body.decision == "approve" else "denied"
    await firebase.decide_approval(approval_id, new_status=new_status, decided_by=user.uid)

    overall = await recompute_install_verdict(
        firebase, user.uid, doc["install_id"], doc["agent_id"]
    )
    await firebase.append_audit_log(
        user.uid,
        f"approval_{new_status}",
        agent_id=doc.get("agent_id"),
        hostname=doc.get("hostname"),
        package_name=doc.get("name"),
        version=doc.get("version"),
        verdict="ALLOW" if new_status == "approved" else "BLOCK",
        actor=user.uid,
        details={
            "approval_id": approval_id,
            "install_id": doc.get("install_id"),
            "sha256": doc.get("sha256"),
            "score": doc.get("score"),
        },
    )
    logger.info(
        "Approval %s (%s==%s) %s by %s -> install %s verdict=%s",
        approval_id,
        doc["name"],
        doc["version"],
        new_status,
        user.uid,
        doc["install_id"],
        overall,
    )
    return ApprovalDecisionResponse(
        approval_id=approval_id,
        install_id=doc["install_id"],
        status=new_status,
        overall_verdict=overall,
        message=f"Package {doc['name']}=={doc['version']} {new_status}",
    )
