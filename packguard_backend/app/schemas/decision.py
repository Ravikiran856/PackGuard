"""Schemas for batch install decisions."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DecisionItemRequest(BaseModel):
    name: str = Field(..., description="Package name")
    version: str = Field(..., description="Package version")
    sha256: str = Field(..., description="File SHA-256 hash expected")
    filename: str = Field(..., description="Archive filename (.whl, .tar.gz, etc.)")
    needs_build: bool = Field(False, description="True if sdist requires build/compilation")
    parent: Optional[str] = Field(None, description="Root or parent dependency requesting this package")


class BatchDecisionRequest(BaseModel):
    requested: List[str] = Field(..., description="List of root packages requested by pip install")
    items: List[DecisionItemRequest] = Field(..., description="Resolved dependency tree items with hashes")
    threshold: Optional[float] = Field(None, description="Optional risk threshold override (default: server setting)")
    force: bool = Field(False, description="True if forced install override (logged in audit trail)")
    idempotency_key: Optional[str] = Field(None, max_length=128, description="Client-generated key to prevent duplicate records on retry")


class FindingSnippet(BaseModel):
    category: str
    title: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    severity: Optional[str] = "medium"
    code_snippet: Optional[str] = None


class DecisionItemResult(BaseModel):
    name: str
    version: str
    score: float
    verdict: str  # "ALLOW" | "BLOCK" | "PENDING_APPROVAL"
    top_findings: List[FindingSnippet] = []
    reasons: List[str] = []
    hard_rule_triggered: Optional[str] = None
    scan_id: Optional[str] = None
    approval_id: Optional[str] = None
    sha256: Optional[str] = None
    parent: Optional[str] = None
    allowlisted: bool = False


class BatchDecisionResponse(BaseModel):
    install_id: str
    verdict: str  # "ALLOW" | "BLOCK" | "PENDING_APPROVAL"
    threshold: float
    highest_risk: float
    items: List[DecisionItemResult]
    message: Optional[str] = None
    scan_id: Optional[str] = None
    persisted: bool = False
    pending_approval_ids: List[str] = []
    approval_timeout_seconds: Optional[int] = None
