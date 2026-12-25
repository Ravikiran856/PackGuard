"""HTTP Client for communicating with the PackGuard backend API."""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any, Dict, List, Optional

import requests

from packguard_agent.config import get_api_url, get_credentials
from packguard_agent.signing import get_or_create_signing_keypair, sign_request_headers

logger = logging.getLogger(__name__)


class APIError(Exception):
    """Base API communication error."""


class UnauthorizedError(APIError):
    """Token missing, expired, or revoked."""


class SessionRequiredError(APIError):
    """No active phone session exists when SESSION_REQUIRED=true."""


class PackGuardClient:
    def __init__(self, base_url: Optional[str] = None):
        self.base_url = (base_url or get_api_url()).rstrip("/")
        self.session = requests.Session()

    def _url(self, path: str) -> str:
        clean_path = path.lstrip("/")
        return f"{self.base_url}/{clean_path}"

    @staticmethod
    def _raise_unauthorized(resp: requests.Response) -> None:
        """Raise UnauthorizedError preserving the backend's 401 detail when available."""
        detail: Optional[str] = None
        try:
            body = resp.json()
            if isinstance(body, dict):
                raw_detail = body.get("detail")
                if isinstance(raw_detail, str) and raw_detail.strip():
                    detail = raw_detail.strip()
                elif isinstance(raw_detail, dict):
                    msg = raw_detail.get("message") or raw_detail.get("detail")
                    if isinstance(msg, str) and msg.strip():
                        detail = msg.strip()
        except Exception:
            detail = None

        if detail:
            raise UnauthorizedError(detail)
        raise UnauthorizedError("Agent token is invalid or revoked. Run: packguard login")

    def link_start(self, hostname: str, os_name: str) -> Dict[str, Any]:
        url = self._url("v1/link/start")
        try:
            kp = get_or_create_signing_keypair()
            payload = {
                "hostname": hostname,
                "os": os_name,
                "public_key": kp.public_key_b64,
                "key_id": kp.key_id,
            }
            resp = self.session.post(url, json=payload, timeout=10)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:
            raise APIError(f"Failed to start linking with {url}: {exc}") from exc

    def link_poll(self, device_code: str) -> Dict[str, Any]:
        url = self._url("v1/link/poll")
        try:
            resp = self.session.get(url, params={"device_code": device_code}, timeout=10)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:
            raise APIError(f"Polling error: {exc}") from exc

    def evaluate_batch(
        self,
        requested: List[str],
        items: List[Dict[str, Any]],
        token: Optional[str] = None,
        threshold: Optional[float] = None,
        force: bool = False,
        session_token: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not token:
            token, _ = get_credentials()
        if not token:
            raise UnauthorizedError("No agent token found. Run: packguard login")

        url = self._url("v1/decisions/batch")
        payload: Dict[str, Any] = {"requested": requested, "items": items, "force": force}
        if threshold is not None:
            payload["threshold"] = threshold
        if idempotency_key:
            payload["idempotency_key"] = idempotency_key

        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers: Dict[str, str] = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            **sign_request_headers(body_bytes),
        }
        if session_token:
            headers["X-PackGuard-Session"] = session_token

        decision_timeout = float(os.environ.get("PACKGUARD_DECISION_TIMEOUT", "120"))
        if len(items) > 5:
            print(
                f"[PackGuard] Scanning {len(items)} packages "
                "(cold dependency trees may take up to ~60s; cached packages are instant)...",
                file=sys.stderr,
            )

        try:
            resp = self.session.post(url, data=body_bytes, headers=headers, timeout=decision_timeout)
            if resp.status_code == 401:
                self._raise_unauthorized(resp)
            if resp.status_code == 403:
                try:
                    detail = resp.json().get("detail")
                except Exception:
                    detail = None
                if isinstance(detail, dict) and detail.get("code") == "SESSION_REQUIRED":
                    raise SessionRequiredError(
                        detail.get("message") or "Open PackGuard on your phone and start a session."
                    )
            resp.raise_for_status()
            return resp.json()
        except (UnauthorizedError, SessionRequiredError):
            raise
        except requests.Timeout as exc:
            raise APIError(
                f"PackGuard scan timed out after {int(decision_timeout)}s while analyzing {len(items)} packages. "
                "Partial scan results are cached; retry in a moment or increase PACKGUARD_DECISION_TIMEOUT."
            ) from exc
        except requests.RequestException as exc:
            raise APIError(f"Backend decision evaluation error: {exc}") from exc

    def get_current_session(self, token: Optional[str] = None, timeout: float = 4.0) -> Dict[str, Any]:
        if not token:
            token, _ = get_credentials()
        if not token:
            raise UnauthorizedError("No agent token found. Run: packguard login")

        url = self._url("v1/sessions/current")
        headers = {"Authorization": f"Bearer {token}", **sign_request_headers(b"")}
        try:
            resp = self.session.get(url, headers=headers, timeout=timeout)
            if resp.status_code == 401:
                self._raise_unauthorized(resp)
            resp.raise_for_status()
            return resp.json()
        except UnauthorizedError:
            raise
        except requests.RequestException as exc:
            raise APIError(f"Failed to query session status: {exc}") from exc

    def poll_agent_events(
        self,
        token: Optional[str] = None,
        since: Optional[float] = None,
        timeout: float = 1.0,
    ) -> List[Dict[str, Any]]:
        if not token:
            token, _ = get_credentials()
        if not token:
            return []
        url = self._url("v1/agent/events")
        params: Dict[str, Any] = {"mode": "poll", "timeout": timeout}
        if since is not None:
            params["since"] = since
        try:
            resp = self.session.get(
                url,
                headers={"Authorization": f"Bearer {token}", **sign_request_headers(b"")},
                params=params,
                timeout=timeout + 2.0,
            )
            if resp.status_code == 200:
                return list(resp.json().get("events", []))
        except requests.RequestException:
            pass
        return []

    def stream_agent_events(
        self,
        token: Optional[str] = None,
        timeout: float = 20.0,
    ):
        """Yield parsed SSE (event_name, data_dict) tuples from /v1/agent/events."""
        import json as _json

        if not token:
            token, _ = get_credentials()
        if not token:
            return

        url = self._url("v1/agent/events")
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "text/event-stream",
            **sign_request_headers(b""),
        }
        with self.session.get(
            url,
            headers=headers,
            params={"timeout": timeout},
            stream=True,
            timeout=(4.0, timeout + 5.0),
        ) as resp:
            if resp.status_code == 401:
                self._raise_unauthorized(resp)
            resp.raise_for_status()
            event_name = "message"
            data_lines: List[str] = []
            for raw_line in resp.iter_lines(decode_unicode=True):
                if raw_line is None:
                    continue
                line = raw_line.strip("\r")
                if not line:
                    if data_lines:
                        raw_data = "\n".join(data_lines)
                        try:
                            parsed = _json.loads(raw_data)
                        except Exception:
                            parsed = {"raw": raw_data}
                        yield event_name, parsed
                    event_name = "message"
                    data_lines = []
                elif line.startswith(":"):
                    continue
                elif line.startswith("event:"):
                    event_name = line[6:].strip()
                elif line.startswith("data:"):
                    data_lines.append(line[5:].strip())
