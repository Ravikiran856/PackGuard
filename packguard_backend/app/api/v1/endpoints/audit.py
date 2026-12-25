"""Append-only audit log query endpoint for phone History and compliance."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, Query, status

from app.deps import CurrentUser, get_firebase_service
from app.schemas.audit import AuditLogEntry, AuditLogListResponse
from app.services.firebase_service import FirebaseService

router = APIRouter(prefix="/audit", tags=["audit"])


def _iso(val: Any) -> str:
    if isinstance(val, datetime):
        if val.tzinfo is None:
            val = val.replace(tzinfo=timezone.utc)
        return val.isoformat()
    return str(val) if val else ""


@router.get("", response_model=AuditLogListResponse, status_code=status.HTTP_200_OK)
async def list_audit_entries(
    user: CurrentUser,
    firebase: Annotated[FirebaseService, Depends(get_firebase_service)],
    agent_id: Annotated[Optional[str], Query(description="Filter by agent_id")] = None,
    hostname: Annotated[Optional[str], Query(description="Filter by laptop hostname")] = None,
    package: Annotated[Optional[str], Query(description="Filter by package name")] = None,
    verdict: Annotated[Optional[str], Query(description="Filter by verdict")] = None,
    event_type: Annotated[Optional[str], Query(description="Filter by event_type")] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> AuditLogListResponse:
    """List immutable security audit entries filtered by laptop, package, or verdict."""
    rows = await firebase.list_audit_logs(
        user.uid,
        agent_id=agent_id,
        hostname=hostname,
        package_name=package,
        verdict=verdict,
        event_type=event_type,
        limit=limit,
    )
    entries = [
        AuditLogEntry(
            entry_id=r["entry_id"],
            uid=r["uid"],
            event_type=r["event_type"],
            agent_id=r.get("agent_id"),
            hostname=r.get("hostname"),
            package_name=r.get("package_name"),
            version=r.get("version"),
            verdict=r.get("verdict"),
            actor=r.get("actor"),
            details=dict(r.get("details") or {}),
            timestamp=_iso(r.get("timestamp")),
        )
        for r in rows
    ]
    return AuditLogListResponse(entries=entries, total=len(entries))
