"""Schemas for interactive phone-to-laptop install approvals and FCM device tokens."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class FcmTokenRegisterRequest(BaseModel):
    fcm_token: str = Field(..., min_length=1, max_length=4096)
    device_name: Optional[str] = Field(None, max_length=128)
    platform: Optional[str] = Field("android", max_length=32)


class FcmTokenRegisterResponse(BaseModel):
    status: str = "registered"
    token_count: int


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "deny"]


class ApprovalItemResponse(BaseModel):
    approval_id: str
    install_id: str
    agent_id: str
    uid: str
    name: str
    version: str
    sha256: str
    filename: Optional[str] = None
    parent: Optional[str] = None
    dependency_path: List[str] = []
    hostname: Optional[str] = None
    score: float
    top_findings: List[Dict[str, Any]] = []
    reasons: List[str] = []
    status: str  # "pending" | "approved" | "denied"
    requested_at: str
    expires_at: str
    decided_at: Optional[str] = None
    decided_by: Optional[str] = None


class ApprovalListResponse(BaseModel):
    approvals: List[ApprovalItemResponse]


class ApprovalDecisionResponse(BaseModel):
    approval_id: str
    install_id: str
    status: str
    overall_verdict: str
    message: str
