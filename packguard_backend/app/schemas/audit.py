"""Schemas for the append-only security audit log."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel


class AuditLogEntry(BaseModel):
    entry_id: str
    uid: str
    event_type: str
    agent_id: Optional[str] = None
    hostname: Optional[str] = None
    package_name: Optional[str] = None
    version: Optional[str] = None
    verdict: Optional[str] = None
    actor: Optional[str] = None
    details: Dict[str, Any] = {}
    timestamp: str


class AuditLogListResponse(BaseModel):
    entries: List[AuditLogEntry]
    total: int
