"""Health and readiness check endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Any, Dict

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse

from app.core.config import Settings, get_settings
from app.deps import get_firebase_service, get_risk_model
from app.schemas.common import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
async def health(settings: Annotated[Settings, Depends(get_settings)]) -> HealthResponse:
    """Liveness probe: confirms the HTTP server is up."""
    return HealthResponse(
        status="ok",
        modelVersion=settings.model_version,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.get("/ready")
async def readiness(settings: Annotated[Settings, Depends(get_settings)]) -> JSONResponse:
    """
    Readiness probe: confirms ML model is loaded and Firestore is initialized
    when running in production or with Firebase credentials configured.
    """
    checks: Dict[str, Any] = {"model": False, "firestore": "memory"}
    ready = True

    try:
        model = get_risk_model()
        checks["model"] = getattr(model, "model", None) is not None
        if not checks["model"]:
            ready = False
    except Exception:
        checks["model"] = False
        ready = False

    is_prod = (settings.environment or "").strip().lower() == "production"
    fb = get_firebase_service()
    if fb._db is not None:
        checks["firestore"] = "connected"
    elif is_prod or settings.firebase_credentials_path:
        checks["firestore"] = "disconnected"
        ready = False

    payload = {
        "status": "ready" if ready else "not_ready",
        "modelVersion": settings.model_version,
        "rulesVersion": settings.rules_version,
        "checks": checks,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    return JSONResponse(
        status_code=status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=payload,
    )
