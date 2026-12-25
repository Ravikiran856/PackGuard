"""Client-side session verification, local JWT caching, and kill-switch event handling."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import threading
import time
from typing import Any, Dict, Optional

from packguard_agent.client import APIError, PackGuardClient, UnauthorizedError
from packguard_agent.config import (
    clear_cached_session,
    get_agent_id,
    get_cached_session,
    is_session_required_configured,
    save_cached_session,
    set_agent_id,
    set_session_required_cached,
)
from packguard_agent.jwt_verify import SessionTokenError, verify_session_token

logger = logging.getLogger(__name__)

OPEN_APP_PROMPT = "Open PackGuard on your phone and start a session."


@dataclass
class SessionCheckResult:
    allowed: bool
    active: bool
    session_token: Optional[str] = None
    expires_at: Optional[float] = None
    session_id: Optional[str] = None
    offline_cached: bool = False
    message: Optional[str] = None


def _parse_exp_to_ts(claims: Dict[str, Any]) -> Optional[float]:
    exp = claims.get("exp")
    if exp is None:
        return None
    try:
        return float(exp)
    except (TypeError, ValueError):
        return None


def _validate_cached_entry(
    cached: Dict[str, Any], now_ts: Optional[float] = None
) -> Optional[SessionCheckResult]:
    token = cached.get("token")
    verify_key = cached.get("verify_key")
    expected_agent_id = get_agent_id() or cached.get("agent_id")
    if not token or not verify_key:
        return None
    try:
        claims = verify_session_token(
            token,
            verify_key,
            expected_agent_id=expected_agent_id,
            now_ts=now_ts,
        )
    except SessionTokenError as exc:
        logger.info("Cached session invalid or expired: %s", exc)
        clear_cached_session()
        return None

    return SessionCheckResult(
        allowed=True,
        active=True,
        session_token=token,
        expires_at=_parse_exp_to_ts(claims),
        session_id=claims.get("session_id") or cached.get("session_id"),
        offline_cached=True,
        message="Active session verified locally",
    )


def ensure_active_session(
    client: PackGuardClient,
    token: str,
    *,
    now_ts: Optional[float] = None,
) -> SessionCheckResult:
    """
    Verify whether an active phone session exists before resolving dependencies.
    - Queries /v1/sessions/current when backend is reachable.
    - Falls back to locally verified cached session JWT during short network blips.
    - Fails closed once expired or after a session_ended kill switch.
    """
    expected_agent_id = get_agent_id()

    try:
        remote = client.get_current_session(token=token, timeout=3.0)
        remote_agent_id = remote.get("agent_id")
        if remote_agent_id and not expected_agent_id:
            set_agent_id(remote_agent_id)
            expected_agent_id = remote_agent_id

        session_required = bool(remote.get("session_required", False))
        set_session_required_cached(session_required)

        if remote.get("active") and remote.get("token") and remote.get("verify_key"):
            try:
                claims = verify_session_token(
                    remote["token"],
                    remote["verify_key"],
                    expected_agent_id=expected_agent_id,
                    now_ts=now_ts,
                )
            except SessionTokenError as exc:
                clear_cached_session()
                return SessionCheckResult(
                    allowed=False,
                    active=False,
                    message=f"{OPEN_APP_PROMPT} ({exc})",
                )

            save_cached_session(
                {
                    "token": remote["token"],
                    "verify_key": remote["verify_key"],
                    "agent_id": claims.get("agent_id") or remote_agent_id,
                    "session_id": claims.get("session_id") or remote.get("session_id"),
                    "expires_at": claims.get("exp"),
                }
            )
            return SessionCheckResult(
                allowed=True,
                active=True,
                session_token=remote["token"],
                expires_at=_parse_exp_to_ts(claims),
                session_id=claims.get("session_id"),
                offline_cached=False,
                message="Session active",
            )

        # Backend explicitly reports no active session (or ended via kill switch)
        clear_cached_session()
        if session_required or is_session_required_configured():
            return SessionCheckResult(
                allowed=False,
                active=False,
                message=OPEN_APP_PROMPT,
            )
        return SessionCheckResult(
            allowed=True,
            active=False,
            message="Session optional (SESSION_REQUIRED=false)",
        )

    except UnauthorizedError:
        clear_cached_session()
        raise
    except APIError as exc:
        # Short network blip: check local cached JWT signature and expiry
        cached = get_cached_session()
        if cached:
            local_res = _validate_cached_entry(cached, now_ts=now_ts)
            if local_res is not None:
                return local_res
            # Had a cached session that expired or failed validation -> fail closed!
            return SessionCheckResult(
                allowed=False,
                active=False,
                message=OPEN_APP_PROMPT,
            )

        if is_session_required_configured():
            return SessionCheckResult(
                allowed=False,
                active=False,
                message=OPEN_APP_PROMPT,
            )

        logger.debug("Session check unreachable (%s) and session enforcement off", exc)
        return SessionCheckResult(
            allowed=True,
            active=False,
            message="Backend unreachable; proceeding with standard evaluation",
        )


def handle_agent_event(event_name: str, data: Dict[str, Any]) -> None:
    """Process a real-time SSE/poll event from /v1/agent/events."""
    if event_name == "session_ended":
        logger.warning("Received session_ended (%s) — clearing cached session", data.get("ended_by"))
        clear_cached_session()
    elif event_name == "session_started":
        token = data.get("token")
        verify_key = data.get("verify_key")
        if token and verify_key:
            try:
                claims = verify_session_token(
                    token,
                    verify_key,
                    expected_agent_id=get_agent_id(),
                )
                save_cached_session(
                    {
                        "token": token,
                        "verify_key": verify_key,
                        "agent_id": claims.get("agent_id"),
                        "session_id": claims.get("session_id"),
                        "expires_at": claims.get("exp"),
                    }
                )
            except SessionTokenError:
                pass


class SessionKillWatcher:
    """Daemon thread listening for session_ended events during an in-flight pip command."""

    def __init__(self, client: PackGuardClient, token: str) -> None:
        self._client = client
        self._token = token
        self.killed = threading.Event()
        self.ended_by: Optional[str] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        try:
            for event_name, data in self._client.stream_agent_events(token=self._token, timeout=15.0):
                if self._stop.is_set():
                    break
                handle_agent_event(event_name, data)
                if event_name == "session_ended":
                    self.ended_by = str(data.get("ended_by") or "user")
                    self.killed.set()
                    break
        except Exception:
            # Do not crash pip on transient SSE disconnect
            pass


def format_time_remaining(exp_ts: float, now_ts: Optional[float] = None) -> str:
    """Format remaining seconds until session expiry as e.g. '1h 24m 10s'."""
    now = time.time() if now_ts is None else now_ts
    remaining = int(max(0, exp_ts - now))
    hours, rem = divmod(remaining, 3600)
    minutes, seconds = divmod(rem, 60)
    if hours > 0:
        return f"{hours}h {minutes}m {seconds}s"
    if minutes > 0:
        return f"{minutes}m {seconds}s"
    return f"{seconds}s"


def get_session_status_summary(
    client: Optional[PackGuardClient] = None,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Return display-friendly session status dict for `packguard status`."""
    backend_unavailable = False
    if client is not None and token:
        try:
            res = ensure_active_session(client, token)
            reached_backend = not res.offline_cached and "unreachable" not in (res.message or "").lower()
            if res.active and res.expires_at:
                exp_dt = datetime.fromtimestamp(res.expires_at, tz=timezone.utc).isoformat()
                return {
                    "state": "Active (cached)" if res.offline_cached else "Active",
                    "time_left": format_time_remaining(res.expires_at),
                    "expires_at": exp_dt,
                    "session_id": res.session_id,
                    "offline_cached": res.offline_cached,
                    "token_verified": reached_backend,
                    "backend_unavailable": not reached_backend,
                }
            if reached_backend:
                return {
                    "state": "Inactive",
                    "time_left": "None",
                    "expires_at": None,
                    "session_id": None,
                    "offline_cached": False,
                    "token_verified": True,
                    "backend_unavailable": False,
                }
            backend_unavailable = True
        except UnauthorizedError as exc:
            return {
                "state": "Unauthorized",
                "time_left": "None",
                "expires_at": None,
                "session_id": None,
                "offline_cached": False,
                "unauthorized": True,
                "token_verified": False,
                "backend_unavailable": False,
                "error": str(exc),
            }
        except Exception:
            backend_unavailable = True

    cached = get_cached_session()
    if cached:
        local = _validate_cached_entry(cached)
        if local and local.expires_at:
            exp_dt = datetime.fromtimestamp(local.expires_at, tz=timezone.utc).isoformat()
            return {
                "state": "Active (cached)",
                "time_left": format_time_remaining(local.expires_at),
                "expires_at": exp_dt,
                "session_id": local.session_id,
                "offline_cached": True,
                "token_verified": False,
                "backend_unavailable": backend_unavailable,
            }

    return {
        "state": "Inactive",
        "time_left": "None",
        "expires_at": None,
        "session_id": None,
        "offline_cached": False,
        "token_verified": False,
        "backend_unavailable": backend_unavailable,
    }
