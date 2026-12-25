"""Schemas for managing linked laptop agents."""

from __future__ import annotations

from typing import List, Optional
from pydantic import BaseModel


class AgentItem(BaseModel):
    agent_id: str
    hostname: str
    os: str
    created_at: str
    last_seen: str
    revoked: bool


class AgentListResponse(BaseModel):
    agents: List[AgentItem]
