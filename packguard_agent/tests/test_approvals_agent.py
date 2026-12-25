"""Tests for Phase 2 Step (c): Agent PENDING_APPROVAL countdown and decision_ready handling."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from packguard_agent.pip_shim import handle_pip_command


@pytest.fixture(autouse=True)
def isolated_cfg(tmp_path, monkeypatch):
    monkeypatch.setattr("packguard_agent.config._CONFIG_DIR", tmp_path)
    monkeypatch.setattr("packguard_agent.config._CREDENTIALS_FILE", tmp_path / "credentials.json")
    monkeypatch.setattr("packguard_agent.config._CONFIG_FILE", tmp_path / "config.json")
    monkeypatch.setattr("packguard_agent.config._SESSION_FILE", tmp_path / "session.json")
    monkeypatch.delenv("_PACKGUARD_REAL_PIP", raising=False)
    monkeypatch.delenv("PACKGUARD_SESSION_REQUIRED", raising=False)
    monkeypatch.setattr("packguard_agent.config.keyring.get_password", lambda *a, **kw: None)
    monkeypatch.setattr("packguard_agent.config.keyring.set_password", lambda *a, **kw: None)


def _pending_decision(install_id: str = "inst-appr-1", timeout_seconds: int = 120):
    return {
        "install_id": install_id,
        "verdict": "PENDING_APPROVAL",
        "threshold": 20.0,
        "highest_risk": 38.0,
        "approval_timeout_seconds": timeout_seconds,
        "pending_approval_ids": ["appr-1"],
        "items": [
            {
                "name": "borderline-pkg",
                "version": "1.2.3",
                "score": 38.0,
                "verdict": "PENDING_APPROVAL",
                "parent": "root-app",
                "approval_id": "appr-1",
                "top_findings": [],
                "reasons": ["Uses subprocess"],
            }
        ],
    }


def test_pending_approval_prints_countdown_and_continues_on_allow(monkeypatch, capsys):
    """On PENDING_APPROVAL + decision_ready(ALLOW), prints countdown prompt and proceeds to real pip."""
    monkeypatch.delenv("_PACKGUARD_REAL_PIP", raising=False)
    with patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_test", "u@test.com")):
        with patch("packguard_agent.pip_shim.PackGuardClient.get_current_session", return_value={"active": False, "session_required": False, "agent_id": "a1", "verify_key": "k"}):
            with patch(
                "packguard_agent.pip_shim.resolve_dependency_tree",
                return_value=(["root-app"], [{"name": "borderline-pkg", "version": "1.2.3", "sha256": "h1", "filename": "b.whl", "needs_build": False, "parent": "root-app"}]),
            ):
                with patch("packguard_agent.pip_shim.PackGuardClient.evaluate_batch", return_value=_pending_decision()):
                    with patch(
                        "packguard_agent.approval.PackGuardClient.stream_agent_events",
                        return_value=iter([("decision_ready", {"install_id": "inst-appr-1", "verdict": "ALLOW"})]),
                    ):
                        with patch("packguard_agent.pip_shim.run_real_pip", return_value=0) as mock_pip:
                            code = handle_pip_command(["install", "root-app"])
                            assert code == 0
                            mock_pip.assert_called_once_with(["install", "root-app"])

    out = capsys.readouterr().out
    assert "Waiting for approval on your phone... (2:00)" in out


def test_pending_approval_aborts_when_denied(monkeypatch, capsys):
    """When decision_ready returns BLOCK/denied, aborts with clear message and exit 1."""
    monkeypatch.delenv("_PACKGUARD_REAL_PIP", raising=False)
    with patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_test", "u@test.com")):
        with patch("packguard_agent.pip_shim.PackGuardClient.get_current_session", return_value={"active": False, "session_required": False, "agent_id": "a1", "verify_key": "k"}):
            with patch(
                "packguard_agent.pip_shim.resolve_dependency_tree",
                return_value=(["root-app"], [{"name": "borderline-pkg", "version": "1.2.3", "sha256": "h1", "filename": "b.whl", "needs_build": False}]),
            ):
                with patch("packguard_agent.pip_shim.PackGuardClient.evaluate_batch", return_value=_pending_decision()):
                    with patch(
                        "packguard_agent.approval.PackGuardClient.stream_agent_events",
                        return_value=iter([("decision_ready", {"install_id": "inst-appr-1", "verdict": "BLOCK"})]),
                    ):
                        with patch("packguard_agent.pip_shim.run_real_pip") as mock_pip:
                            code = handle_pip_command(["install", "root-app"])
                            assert code == 1
                            mock_pip.assert_not_called()

    out = capsys.readouterr().out
    assert "denied or timed out" in out.lower()


def test_pending_approval_timeout_defaults_to_deny(monkeypatch, capsys):
    """When countdown reaches zero without decision_ready, aborts cleanly (default DENY)."""
    monkeypatch.delenv("_PACKGUARD_REAL_PIP", raising=False)
    with patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_test", "u@test.com")):
        with patch("packguard_agent.pip_shim.PackGuardClient.get_current_session", return_value={"active": False, "session_required": False, "agent_id": "a1", "verify_key": "k"}):
            with patch(
                "packguard_agent.pip_shim.resolve_dependency_tree",
                return_value=(["root-app"], [{"name": "borderline-pkg", "version": "1.2.3", "sha256": "h1", "filename": "b.whl", "needs_build": False}]),
            ):
                with patch("packguard_agent.pip_shim.PackGuardClient.evaluate_batch", return_value=_pending_decision(timeout_seconds=1)):
                    with patch("packguard_agent.approval.PackGuardClient.stream_agent_events", return_value=iter([])):
                        with patch("packguard_agent.approval.PackGuardClient.poll_agent_events", return_value=[]):
                            with patch("packguard_agent.pip_shim.run_real_pip") as mock_pip:
                                code = handle_pip_command(["install", "root-app"])
                                assert code == 1
                                mock_pip.assert_not_called()

    out = capsys.readouterr().out
    assert "timed out" in out.lower()
