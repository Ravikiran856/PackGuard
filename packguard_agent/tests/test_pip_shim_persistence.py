"""Tests for CLI pip_shim idempotency_key submission and persistence confirmation."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from packguard_agent.client import APIError
from packguard_agent.pip_shim import console, handle_pip_command
from packguard_agent.session import SessionCheckResult


def test_pip_shim_blocked_sends_idempotency_key_and_confirms_persistence():
    mock_client = MagicMock()
    mock_client.evaluate_batch.return_value = {
        "install_id": "inst-1",
        "scan_id": "scan-123",
        "persisted": True,
        "verdict": "BLOCK",
        "highest_risk": 15.0,
        "threshold": 5.0,
        "items": [
            {
                "name": "requests",
                "version": "2.32.3",
                "score": 15.0,
                "verdict": "BLOCK",
                "reasons": ["Score >= threshold"],
                "top_findings": [],
            }
        ],
    }

    with (
        patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_tok", "u@example.com")),
        patch("packguard_agent.pip_shim.PackGuardClient", return_value=mock_client),
        patch(
            "packguard_agent.pip_shim.ensure_active_session",
            return_value=SessionCheckResult(allowed=True, active=False),
        ),
        patch(
            "packguard_agent.pip_shim.resolve_dependency_tree",
            return_value=(["requests"], [{"name": "requests", "version": "2.32.3", "sha256": "a" * 64, "filename": "r.whl", "needs_build": False, "parent": "requests"}]),
        ),
        patch("packguard_agent.pip_shim.save_batch_decisions"),
        patch("packguard_agent.pip_shim.run_real_pip") as mock_real_pip,
    ):
        with console.capture() as cap:
            rc = handle_pip_command(["install", "requests", "--packguard-threshold", "5"])

    assert rc == 1
    mock_real_pip.assert_not_called()
    _, kwargs = mock_client.evaluate_batch.call_args
    assert kwargs["idempotency_key"]
    assert "scan-123" in cap.get()


def test_pip_shim_warns_when_persistence_not_confirmed():
    mock_client = MagicMock()
    mock_client.evaluate_batch.return_value = {
        "install_id": "inst-2",
        "persisted": False,
        "verdict": "ALLOW",
        "highest_risk": 2.0,
        "threshold": 20.0,
        "items": [{"name": "requests", "version": "2.32.3", "score": 2.0, "verdict": "ALLOW"}],
    }

    with (
        patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_tok", "u@example.com")),
        patch("packguard_agent.pip_shim.PackGuardClient", return_value=mock_client),
        patch(
            "packguard_agent.pip_shim.ensure_active_session",
            return_value=SessionCheckResult(allowed=True, active=False),
        ),
        patch(
            "packguard_agent.pip_shim.resolve_dependency_tree",
            return_value=(["requests"], [{"name": "requests", "version": "2.32.3", "sha256": "a" * 64, "filename": "r.whl", "needs_build": False, "parent": "requests"}]),
        ),
        patch("packguard_agent.pip_shim.save_batch_decisions"),
        patch("packguard_agent.pip_shim.run_real_pip", return_value=0) as mock_real_pip,
    ):
        with console.capture() as cap:
            rc = handle_pip_command(["install", "requests"])

    assert rc == 0
    mock_real_pip.assert_called_once()
    assert "did not confirm scan history persistence" in cap.get()


def test_pip_shim_fails_closed_on_backend_error():
    mock_client = MagicMock()
    mock_client.evaluate_batch.side_effect = APIError("Backend unavailable")

    with (
        patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_tok", "u@example.com")),
        patch("packguard_agent.pip_shim.PackGuardClient", return_value=mock_client),
        patch(
            "packguard_agent.pip_shim.ensure_active_session",
            return_value=SessionCheckResult(allowed=True, active=False),
        ),
        patch(
            "packguard_agent.pip_shim.resolve_dependency_tree",
            return_value=(["requests"], [{"name": "requests", "version": "2.32.3", "sha256": "a" * 64, "filename": "r.whl", "needs_build": False, "parent": "requests"}]),
        ),
        patch("packguard_agent.pip_shim.run_real_pip") as mock_real_pip,
    ):
        rc = handle_pip_command(["install", "requests"])

    assert rc == 1
    mock_real_pip.assert_not_called()
