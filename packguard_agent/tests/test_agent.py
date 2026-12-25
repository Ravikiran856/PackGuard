"""Tests for PackGuard laptop agent CLI and pip shim."""

import os
from unittest.mock import MagicMock, patch
import pytest

from packguard_agent.pip_shim import handle_pip_command, run_real_pip
from packguard_agent.resolver import extract_requested_packages, _parse_report
from packguard_agent.shim_installer import install_shim, uninstall_shim, SHIM_DIR


def test_extract_requested_packages(tmp_path):
    req_file = tmp_path / "req.txt"
    req_file.write_text("flask>=2.0\n# comment\nrequests[security]\n", encoding="utf-8")

    args = ["install", "urllib3==1.26", "-r", str(req_file), "--upgrade"]
    pkgs = extract_requested_packages(args)
    assert "urllib3" in pkgs
    assert "flask" in pkgs
    assert "requests" in pkgs


def test_non_install_passthrough():
    """Non-install commands (e.g. --version, list) pass through to real pip."""
    with patch("packguard_agent.pip_shim.run_real_pip", return_value=0) as mock_real_pip:
        code = handle_pip_command(["--version"])
        assert code == 0
        mock_real_pip.assert_called_once_with(["--version"])


def test_anti_recursion_guard():
    """When _PACKGUARD_REAL_PIP is set, passes through to real pip directly."""
    os.environ["_PACKGUARD_REAL_PIP"] = "1"
    with patch("packguard_agent.pip_shim.run_real_pip", return_value=0) as mock_real_pip:
        code = handle_pip_command(["install", "flask"])
        assert code == 0
        mock_real_pip.assert_called_once_with(["install", "flask"])


def test_unlinked_path(monkeypatch):
    """If agent is not linked, prints error and exits 1 without calling backend or pip."""
    monkeypatch.delenv("_PACKGUARD_REAL_PIP", raising=False)
    with patch("packguard_agent.pip_shim.get_credentials", return_value=(None, None)):
        with patch("packguard_agent.pip_shim.run_real_pip") as mock_real_pip:
            code = handle_pip_command(["install", "requests"])
            assert code == 1
            mock_real_pip.assert_not_called()


def test_allow_path_installs(monkeypatch):
    """When backend returns ALLOW, proceeds to run real pip install."""
    monkeypatch.delenv("_PACKGUARD_REAL_PIP", raising=False)
    with patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_test", "dev@example.com")):
        with patch("packguard_agent.pip_shim.resolve_dependency_tree", return_value=(
            ["six"],
            [{"name": "six", "version": "1.16.0", "sha256": "h123", "filename": "six.whl", "needs_build": False}]
        )):
            fake_decision = {
                "install_id": "inst-1",
                "verdict": "ALLOW",
                "threshold": 20.0,
                "highest_risk": 5.0,
                "items": [{"name": "six", "version": "1.16.0", "score": 5.0, "verdict": "ALLOW", "top_findings": [], "reasons": []}],
            }
            with patch("packguard_agent.pip_shim.PackGuardClient.evaluate_batch", return_value=fake_decision):
                with patch("packguard_agent.pip_shim.run_real_pip", return_value=0) as mock_real_pip:
                    code = handle_pip_command(["install", "six"])
                    assert code == 0
                    mock_real_pip.assert_called_once_with(["install", "six"])


def test_block_path_blocks_without_installing(monkeypatch):
    """When backend returns BLOCK, prints findings and exits 1 without calling real pip."""
    monkeypatch.delenv("_PACKGUARD_REAL_PIP", raising=False)
    with patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_test", "dev@example.com")):
        with patch("packguard_agent.pip_shim.resolve_dependency_tree", return_value=(
            ["reqeusts"],
            [{"name": "reqeusts", "version": "0.1.2", "sha256": "hbad", "filename": "reqeusts.whl", "needs_build": False}]
        )):
            fake_decision = {
                "install_id": "inst-2",
                "verdict": "BLOCK",
                "threshold": 20.0,
                "highest_risk": 91.0,
                "items": [{
                    "name": "reqeusts",
                    "version": "0.1.2",
                    "score": 91.0,
                    "verdict": "BLOCK",
                    "top_findings": [{"category": "Malware", "title": "Reverse shell", "file_path": "setup.py", "line_number": 12, "severity": "high"}],
                    "reasons": ["Typosquat of requests", "Reverse shell detected"],
                    "hard_rule_triggered": "Typosquatting risk",
                }],
            }
            with patch("packguard_agent.pip_shim.PackGuardClient.evaluate_batch", return_value=fake_decision):
                with patch("packguard_agent.pip_shim.run_real_pip") as mock_real_pip:
                    code = handle_pip_command(["install", "reqeusts"])
                    assert code == 1
                    mock_real_pip.assert_not_called()


def test_force_flag_overrides_block(monkeypatch):
    """When --force is specified, prints warning and proceeds with install."""
    monkeypatch.delenv("_PACKGUARD_REAL_PIP", raising=False)
    with patch("packguard_agent.pip_shim.get_credentials", return_value=("pg_live_test", "dev@example.com")):
        with patch("packguard_agent.pip_shim.resolve_dependency_tree", return_value=(
            ["demo"],
            [{"name": "demo", "version": "1.0", "sha256": "h999", "filename": "demo.whl", "needs_build": False}]
        )):
            fake_decision = {
                "install_id": "inst-force",
                "verdict": "BLOCK",
                "threshold": 20.0,
                "highest_risk": 75.0,
                "items": [{"name": "demo", "version": "1.0", "score": 75.0, "verdict": "BLOCK", "top_findings": [], "reasons": []}],
            }
            with patch("packguard_agent.pip_shim.PackGuardClient.evaluate_batch", return_value=fake_decision):
                with patch("packguard_agent.pip_shim.run_real_pip", return_value=0) as mock_real_pip:
                    code = handle_pip_command(["install", "--force", "demo"])
                    assert code == 0
                    mock_real_pip.assert_called_once_with(["install", "demo"])


def test_shim_installer_and_uninstaller(tmp_path, monkeypatch):
    """Installs and uninstalls pip shim files in SHIM_DIR."""
    monkeypatch.setattr("packguard_agent.shim_installer.SHIM_DIR", tmp_path)
    res_inst = install_shim()
    assert res_inst == 0
    # On Windows, pip.cmd and pip.bat exist; on Unix, pip exists
    assert any((tmp_path / name).exists() for name in ("pip.cmd", "pip.bat", "pip"))

    res_uninst = uninstall_shim()
    assert res_uninst == 0
    assert not (tmp_path / "pip.cmd").exists()
    assert not (tmp_path / "pip").exists()
