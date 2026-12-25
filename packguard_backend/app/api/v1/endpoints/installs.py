"""Phone and dashboard read endpoints for laptop install audits."""

from __future__ import annotations

import logging
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.deps import CurrentUser, get_firebase_service
from app.schemas.decision import DecisionItemResult
from app.schemas.install import (
    InstallDetailResponse,
    InstallHistoryResponse,
    InstallSummaryItem,
)
from app.services.firebase_service import FirebaseService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/installs", tags=["installs"])


def _format_time(val) -> str:
    from datetime import datetime
    if isinstance(val, datetime):
        return val.isoformat()
    return str(val) if val else ""


@router.get("", response_model=InstallHistoryResponse, status_code=status.HTTP_200_OK)
async def list_installs(
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    limit: int = Query(20, ge=1, le=100),
    cursor: Optional[str] = Query(None),
) -> InstallHistoryResponse:
    """Paginated list of laptop install audit decisions for the user."""
    items_raw, next_cursor = await firebase.list_installs(user.uid, limit=limit, cursor=cursor)

    summaries = [
        InstallSummaryItem(
            install_id=doc["installId"],
            agent_id=doc.get("agentId"),
            hostname=doc.get("hostname"),
            requested=doc.get("requested", []),
            verdict=doc.get("verdict", "BLOCK"),
            allowed=doc.get("verdict", "BLOCK") == "ALLOW",
            package_count=doc.get("packageCount", len(doc.get("items", []))),
            highest_risk=float(doc.get("highestRisk", 0.0)),
            threshold=float(doc.get("threshold", 20.0)),
            timestamp=_format_time(doc.get("timestamp")),
        )
        for doc in items_raw
    ]

    return InstallHistoryResponse(items=summaries, next_cursor=next_cursor)


@router.get("/{install_id}", response_model=InstallDetailResponse, status_code=status.HTTP_200_OK)
async def get_install_detail(
    install_id: str,
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
) -> InstallDetailResponse:
    """Detailed install decision result with all evaluated dependencies."""
    doc = await firebase.get_install(user.uid, install_id)
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Install record not found",
        )

    items = [
        DecisionItemResult.model_validate(item)
        for item in doc.get("items", [])
    ]

    return InstallDetailResponse(
        install_id=doc["installId"],
        agent_id=doc.get("agentId"),
        hostname=doc.get("hostname"),
        requested=doc.get("requested", []),
        verdict=doc.get("verdict", "BLOCK"),
        allowed=doc.get("verdict", "BLOCK") == "ALLOW",
        threshold=float(doc.get("threshold", 20.0)),
        highest_risk=float(doc.get("highestRisk", 0.0)),
        timestamp=_format_time(doc.get("timestamp")),
        items=items,
    )
