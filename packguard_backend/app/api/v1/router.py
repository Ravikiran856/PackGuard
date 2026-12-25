"""Aggregate v1 API routers."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import (
    agent_events,
    agents,
    approvals,
    audit,
    auth,
    decisions,
    graph,
    health,
    installs,
    link,
    packages,
    policy,
    scans,
    sessions,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(packages.router)
api_router.include_router(scans.router)
api_router.include_router(graph.router)
api_router.include_router(link.router)
api_router.include_router(agents.router)
api_router.include_router(sessions.router)
api_router.include_router(agent_events.router)
api_router.include_router(approvals.router)
api_router.include_router(policy.router)
api_router.include_router(audit.router)
api_router.include_router(decisions.router)
api_router.include_router(installs.router)
