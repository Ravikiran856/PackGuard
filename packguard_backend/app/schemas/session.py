"""Schemas for mobile-to-laptop time-boxed sessions."""

from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field


DURATION_SECONDS_MAP = {
    "30m": 30 * 60,
    "1h": 60 * 60,
    "4h": 4 * 60 * 60,
    "8h": 8 * 60 * 60,
}


class SessionCreateRequest(BaseModel):
    agent_id: str = Field(..., min_length=1, description="Target linked laptop agent_id")
    duration: Literal["30m", "1h", "4h", "8h"] = Field(
        "1h", description="Session duration: 30m | 1h | 4h | 8h"
    )


class SessionResponse(BaseModel):
    session_id: str
    agent_id: str
    uid: str
    started_at: str
    expires_at: str
    ended_at: Optional[str] = None
    ended_by: Optional[str] = None
    token: str
    verify_key: str
    status: str = "active"


class CurrentSessionResponse(BaseModel):
    active: bool
    session_id: Optional[str] = None
    agent_id: str
    expires_at: Optional[str] = None
    token: Optional[str] = None
    verify_key: str
    session_required: bool


class SessionListResponse(BaseModel):
    sessions: List[SessionResponse]
