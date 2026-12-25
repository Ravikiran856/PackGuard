"""Schemas for viewing install history and audit records on phone/dashboard."""

from __future__ import annotations

from typing import List, Optional
from pydantic import BaseModel
from app.schemas.decision import DecisionItemResult


class InstallSummaryItem(BaseModel):
    install_id: str
    agent_id: Optional[str] = None
    hostname: Optional[str] = None
    requested: List[str] = []
    verdict: str  # "ALLOW" | "BLOCK"
    allowed: bool = False
    package_count: int = 1
    highest_risk: float = 0.0
    threshold: float = 20.0
    timestamp: str


class InstallHistoryResponse(BaseModel):
    items: List[InstallSummaryItem]
    next_cursor: Optional[str] = None


class InstallDetailResponse(BaseModel):
    install_id: str
    agent_id: Optional[str] = None
    hostname: Optional[str] = None
    requested: List[str] = []
    verdict: str
    allowed: bool = False
    threshold: float
    highest_risk: float
    timestamp: str
    items: List[DecisionItemResult]
