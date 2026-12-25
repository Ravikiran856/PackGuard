"""Schemas for per-user security policy configuration."""

from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class PolicySettings(BaseModel):
    threshold: float = Field(20.0, ge=0.0, le=100.0, description="Block/approval score cutoff")
    mode: Literal["strict", "approval"] = Field("strict", description="Decision policy mode")
    fail_mode: Literal["closed", "open"] = Field("closed", description="Fail behavior when upstream unreachable")
    allowlist: List[str] = Field(default_factory=list, description="Explicitly trusted package names")
    denylist: List[str] = Field(default_factory=list, description="Explicitly blocked package names")
    max_session: Literal["30m", "1h", "4h", "8h"] = Field(
        "8h", description="Maximum allowed session duration"
    )


class PolicyUpdateRequest(BaseModel):
    threshold: Optional[float] = Field(None, ge=0.0, le=100.0)
    mode: Optional[Literal["strict", "approval"]] = None
    fail_mode: Optional[Literal["closed", "open"]] = None
    allowlist: Optional[List[str]] = None
    denylist: Optional[List[str]] = None
    max_session: Optional[Literal["30m", "1h", "4h", "8h"]] = None
