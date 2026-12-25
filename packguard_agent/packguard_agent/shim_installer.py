"""Installer and uninstaller for the packguard pip shim."""

from __future__ import annotations

import configparser
import os
import shutil
import sys
from pathlib import Path
from typing import Optional

from rich.console import Console

from packguard_agent import config as agent_config
from packguard_agent.proxy import build_proxy_index_url

console = Console()
SHIM_DIR = Path.home() / ".packguard" / "bin"


def get_pip_config_path() -> Path:
    """Return platform-standard pip config file path (Windows: %APPDATA%\\pip\\pip.ini)."""
    override = os.environ.get("PIP_CONFIG_FILE")
    if override:
        return Path(override)
    if sys.platform.startswith("win"):
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        return base / "pip" / "pip.ini"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "pip" / "pip.conf"


def _pip_backup_path() -> Path:
    return agent_config._CONFIG_DIR / "pip_config.backup"


def _pip_marker_path() -> Path:
    return agent_config._CONFIG_DIR / "pip_config_managed.txt"


def configure_pip_proxy_index(port: Optional[int] = None) -> Path:
    """
    Write the authenticated local PackGuard proxy index-url into pip.ini / pip.conf,
    backing up any pre-existing pip configuration first.
    """
    pip_cfg_path = get_pip_config_path()
    pip_cfg_path.parent.mkdir(parents=True, exist_ok=True)
    agent_config._CONFIG_DIR.mkdir(parents=True, exist_ok=True)

    backup_path = _pip_backup_path()
    marker_path = _pip_marker_path()
    if pip_cfg_path.exists() and not backup_path.exists() and not marker_path.exists():
        shutil.copy2(pip_cfg_path, backup_path)

    parser = configparser.ConfigParser()
    if pip_cfg_path.exists():
        try:
            parser.read(pip_cfg_path, encoding="utf-8")
        except Exception:
            parser = configparser.ConfigParser()

    if not parser.has_section("global"):
        parser.add_section("global")

    actual_port = int(port if port is not None else agent_config.get_proxy_port())
    local_token = agent_config.get_or_create_proxy_token()
    index_url = build_proxy_index_url(actual_port, local_token)
    parser.set("global", "index-url", index_url)

    with open(pip_cfg_path, "w", encoding="utf-8") as fh:
        parser.write(fh)

    marker_path.write_text(str(pip_cfg_path), encoding="utf-8")
    console.print(f"[green]✓[/green] Configured PackGuard proxy index-url in [cyan]{pip_cfg_path}[/cyan]")
    return pip_cfg_path


def restore_pip_config() -> bool:
    """Restore original pip.ini / pip.conf from backup or cleanly remove PackGuard's entry."""
    pip_cfg_path = get_pip_config_path()
    backup_path = _pip_backup_path()
    marker_path = _pip_marker_path()

    restored = False
    if backup_path.exists():
        pip_cfg_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(backup_path, pip_cfg_path)
        backup_path.unlink()
        restored = True
    elif marker_path.exists() and pip_cfg_path.exists():
        parser = configparser.ConfigParser()
        try:
            parser.read(pip_cfg_path, encoding="utf-8")
            if parser.has_option("global", "index-url"):
                val = parser.get("global", "index-url")
                if "127.0.0.1" in val and "/simple" in val:
                    parser.remove_option("global", "index-url")
            if parser.has_section("global") and not parser.options("global"):
                parser.remove_section("global")
            if parser.sections():
                with open(pip_cfg_path, "w", encoding="utf-8") as fh:
                    parser.write(fh)
            else:
                pip_cfg_path.unlink()
            restored = True
        except Exception:
            pass

    if marker_path.exists():
        try:
            marker_path.unlink()
        except Exception:
            pass
    return restored


def install_shim(configure_proxy: bool = False, proxy_port: Optional[int] = None) -> int:
    """Install pip wrapper in ~/.packguard/bin and provide PATH instructions."""
    SHIM_DIR.mkdir(parents=True, exist_ok=True)

    is_windows = sys.platform.startswith("win")

    if is_windows:
        cmd_content = "@echo off\r\npackguard pip %*\r\n"
        cmd_file = SHIM_DIR / "pip.cmd"
        bat_file = SHIM_DIR / "pip.bat"
        cmd_file.write_text(cmd_content, encoding="utf-8")
        bat_file.write_text(cmd_content, encoding="utf-8")
        console.print(f"[green]✓[/green] Created Windows shim at: [cyan]{cmd_file}[/cyan]")
    else:
        sh_content = '#!/bin/sh\nexec packguard pip "$@"\n'
        sh_file = SHIM_DIR / "pip"
        sh_file.write_text(sh_content, encoding="utf-8")
        sh_file.chmod(0o755)
        console.print(f"[green]✓[/green] Created Unix shim at: [cyan]{sh_file}[/cyan]")

    # Check PATH
    current_path = os.environ.get("PATH", "")
    shim_dir_str = str(SHIM_DIR)

    if shim_dir_str.lower() not in current_path.lower():
        console.print("\n[bold yellow]⚠️  Action required: Add ~/.packguard/bin to your PATH[/bold yellow]")
        if is_windows:
            console.print("To place PackGuard's shim first in PATH, run this in PowerShell:\n")
            console.print(
                f"[bold cyan]$env:Path = \"{shim_dir_str};\" + $env:Path\n"
                f"[Environment]::SetEnvironmentVariable(\"Path\", \"{shim_dir_str};\" + "
                f"[Environment]::GetEnvironmentVariable(\"Path\", \"User\"), \"User\")[/bold cyan]\n"
            )
        else:
            console.print("Add this to your [cyan]~/.bashrc[/cyan] or [cyan]~/.zshrc[/cyan]:\n")
            console.print(f"[bold cyan]export PATH=\"{shim_dir_str}:$PATH\"[/bold cyan]\n")
    else:
        console.print(f"[green]✓[/green] [cyan]{shim_dir_str}[/cyan] is already in your PATH.")

    if configure_proxy:
        configure_pip_config = configure_pip_proxy_index(port=proxy_port)
        console.print(f"[dim]Proxy config written to {configure_pip_config}. Start proxy with: packguard proxy start[/dim]")

    console.print("[bold green]PackGuard pip shim successfully installed![/bold green]")
    return 0


def uninstall_shim() -> int:
    """Remove pip wrapper files from ~/.packguard/bin and restore pip.ini/pip.conf."""
    count = 0
    for name in ("pip.cmd", "pip.bat", "pip"):
        f = SHIM_DIR / name
        if f.exists():
            f.unlink()
            count += 1

    if restore_pip_config():
        console.print("[green]✓[/green] Restored original pip configuration.")

    console.print(f"[green]✓[/green] Removed {count} shim file(s) from [cyan]{SHIM_DIR}[/cyan].")
    return 0
