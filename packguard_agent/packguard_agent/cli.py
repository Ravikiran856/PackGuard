"""CLI entrypoint for packguard command."""

from __future__ import annotations

import argparse
import platform
import socket
import sys
import time
from typing import List, Optional

from rich.console import Console
from rich.panel import Panel

from packguard_agent.client import APIError, PackGuardClient, UnauthorizedError
from packguard_agent.config import (
    clear_credentials,
    get_api_url,
    get_credentials,
    is_session_required_configured,
    set_api_url,
    set_credentials,
)
from packguard_agent.pip_shim import handle_pip_command
from packguard_agent.proxy import get_proxy_status, start_proxy_daemon, stop_proxy_daemon
from packguard_agent.session import get_session_status_summary
from packguard_agent.shim_installer import install_shim, uninstall_shim

console = Console()


def cmd_login(args: argparse.Namespace) -> int:
    """Run interactive 6-digit device linking flow."""
    client = PackGuardClient()
    hostname = socket.gethostname()
    os_name = platform.system()

    console.print(f"[cyan]Connecting to PackGuard backend at [bold]{client.base_url}[/bold]...[/cyan]")
    try:
        data = client.link_start(hostname=hostname, os_name=os_name)
    except APIError as exc:
        console.print(f"[bold red]Linking start failed:[/bold red] {exc}")
        return 1

    device_code = data["device_code"]
    user_code = data["user_code"]
    interval = data.get("interval", 2)
    expires_in = data.get("expires_in", 600)

    # Rich panel instruction matching GitHub CLI style
    instructions = (
        f"[bold white]Open PackGuard on your phone > Devices > Add laptop[/bold white]\n\n"
        f"Enter confirmation code:\n\n"
        f"       [bold cyan]{user_code}[/bold cyan]\n\n"
        f"[dim]Code expires in {expires_in // 60} minutes. Waiting for confirmation...[/dim]"
    )
    console.print(Panel(instructions, title="[bold cyan]Device Linking[/bold cyan]", expand=False))

    start_time = time.time()
    try:
        while time.time() - start_time < expires_in:
            time.sleep(interval)
            try:
                poll = client.link_poll(device_code)
                status = poll.get("status")

                if status == "approved":
                    token = poll.get("agent_token")
                    email = poll.get("user_email") or "User"
                    agent_id = poll.get("agent_id")
                    if token:
                        set_credentials(token, email, agent_id=agent_id)
                        console.print(f"\n[bold green]✓ Successfully linked to [white]{email}[/white]![/bold green]")
                        console.print("[dim]Your pip installs will now be verified against PackGuard security policies.[/dim]")
                        return 0
                    else:
                        existing_token, _ = get_credentials()
                        if existing_token:
                            try:
                                client.get_current_session(token=existing_token)
                                console.print(
                                    "[green]Device already approved and existing credentials verified.[/green]"
                                )
                                return 0
                            except (UnauthorizedError, APIError) as exc:
                                console.print(
                                    "[bold red]Device already approved, but existing credentials "
                                    f"could not be verified ({exc}). Please run 'packguard login' again.[/bold red]"
                                )
                                return 1
                        console.print(
                            "[bold red]Device already approved, but no agent token was returned or stored locally. "
                            "Please run 'packguard login' again.[/bold red]"
                        )
                        return 1

                if status == "expired":
                    console.print("\n[bold red]Link code expired. Please run 'packguard login' again.[/bold red]")
                    return 1

                if status == "denied":
                    console.print("\n[bold red]Link request was denied on the phone.[/bold red]")
                    return 1

            except APIError as exc:
                logger_msg = str(exc)
                time.sleep(interval)

        console.print("\n[bold red]Linking timed out.[/bold red]")
        return 1
    except KeyboardInterrupt:
        console.print("\n[yellow]Linking cancelled by user.[/yellow]")
        return 1


def cmd_logout(args: argparse.Namespace) -> int:
    clear_credentials()
    console.print("[bold green]✓ Logged out from PackGuard. Device token removed.[/bold green]")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    token, email = get_credentials()
    api_url = get_api_url()
    client = PackGuardClient(base_url=api_url) if token else None
    sess_info = get_session_status_summary(client=client, token=token)
    session_state = sess_info["state"]
    time_left = sess_info["time_left"]
    is_unauth = bool(sess_info.get("unauthorized"))
    token_verified = bool(sess_info.get("token_verified"))
    backend_unavailable = bool(sess_info.get("backend_unavailable"))
    err_detail = sess_info.get("error")
    session_color = "red" if is_unauth else ("green" if "Active" in session_state else "yellow")
    if not token:
        token_status = "[red]None[/red]"
    elif is_unauth:
        detail_suffix = f": {err_detail}" if err_detail else " (run: packguard login)"
        token_status = f"[red]Invalid or revoked{detail_suffix}[/red]"
    elif token_verified:
        token_status = "[green]Verified with backend[/green]"
    elif backend_unavailable:
        token_status = "[yellow]Stored locally (unverified — backend unavailable)[/yellow]"
    else:
        token_status = "[yellow]Stored locally (unverified)[/yellow]"
    enforce_label = "Required (SESSION_REQUIRED=true)" if is_session_required_configured() else "Optional"

    console.print(Panel.fit(
        f"[bold]Backend URL:[/bold] [cyan]{api_url}[/cyan]\n"
        f"[bold]Linked Account:[/bold] [green]{email or 'Not linked'}[/green]\n"
        f"[bold]Agent Token:[/bold] {token_status}\n"
        f"[bold]Session State:[/bold] [{session_color}]{session_state}[/{session_color}] ({enforce_label})\n"
        f"[bold]Session Time Left:[/bold] [cyan]{time_left}[/cyan]\n"
        f"[bold]Default Policy Threshold:[/bold] score < 20 (ALLOW), ≥ 20 (BLOCK)",
        title="[bold cyan]PackGuard Laptop Agent Status[/bold cyan]"
    ))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packguard",
        description="PackGuard: Pre-install dependency risk gate for pip",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # login
    subparsers.add_parser("login", help="Link this laptop to your PackGuard phone account")

    # logout
    subparsers.add_parser("logout", help="Remove linked credentials from local keychain")

    # status
    subparsers.add_parser("status", help="Show current linking status and backend settings")

    # install-shim
    inst_parser = subparsers.add_parser("install-shim", help="Install ~/.packguard/bin pip wrapper shim")
    inst_parser.add_argument(
        "--proxy",
        action="store_true",
        help="Configure pip.ini/pip.conf to route python -m pip through the local PackGuard proxy",
    )
    inst_parser.add_argument("--port", type=int, default=None, help="Local PyPI proxy port (default: 8765)")

    # uninstall-shim
    subparsers.add_parser("uninstall-shim", help="Uninstall pip wrapper shim and restore pip config")

    # proxy
    proxy_parser = subparsers.add_parser("proxy", help="Manage local PackGuard PyPI proxy server")
    proxy_sub = proxy_parser.add_subparsers(dest="proxy_action", help="Proxy actions")
    p_start = proxy_sub.add_parser("start", help="Start local PyPI proxy (127.0.0.1 only)")
    p_start.add_argument("--port", type=int, default=None, help="Port to bind on 127.0.0.1")
    p_start.add_argument("--foreground", action="store_true", help="Run proxy in foreground")
    proxy_sub.add_parser("stop", help="Stop local PyPI proxy")
    proxy_sub.add_parser("status", help="Show local PyPI proxy status")

    # pip
    pip_parser = subparsers.add_parser("pip", help="Run pip through the PackGuard security gate")
    pip_parser.add_argument("pip_args", nargs=argparse.REMAINDER, help="Arguments passed to pip")

    # config
    cfg_parser = subparsers.add_parser("config", help="Set configuration options")
    cfg_parser.add_argument("--url", help="Set PACKGUARD_API_URL backend endpoint")

    return parser


def main(argv: Optional[List[str]] = None) -> None:
    if argv is None:
        argv = sys.argv[1:]

    parser = build_parser()
    if not argv:
        parser.print_help()
        sys.exit(0)

    # Handle `packguard pip ...`
    if argv[0] == "pip":
        sys.exit(handle_pip_command(argv[1:]))

    args = parser.parse_args(argv)

    if args.command == "login":
        sys.exit(cmd_login(args))
    elif args.command == "logout":
        sys.exit(cmd_logout(args))
    elif args.command == "status":
        sys.exit(cmd_status(args))
    elif args.command == "install-shim":
        sys.exit(install_shim(configure_proxy=bool(args.proxy), proxy_port=args.port))
    elif args.command == "uninstall-shim":
        sys.exit(uninstall_shim())
    elif args.command == "proxy":
        action = getattr(args, "proxy_action", None)
        if action == "start":
            st = start_proxy_daemon(port=args.port, foreground=bool(args.foreground))
            if st.get("running"):
                console.print(f"[green]✓ PackGuard PyPI proxy running on 127.0.0.1:{st.get('port')} (PID {st.get('pid')})[/green]")
                sys.exit(0)
            console.print("[yellow]PackGuard proxy did not confirm startup.[/yellow]")
            sys.exit(1)
        elif action == "stop":
            if stop_proxy_daemon():
                console.print("[green]✓ Stopped PackGuard local PyPI proxy.[/green]")
            else:
                console.print("[dim]PackGuard proxy was not running.[/dim]")
            sys.exit(0)
        elif action == "status":
            st = get_proxy_status()
            state_str = "[green]Running[/green]" if st.get("running") else "[yellow]Stopped[/yellow]"
            console.print(
                f"[bold]Proxy State:[/bold] {state_str} (127.0.0.1:{st.get('port')}, PID: {st.get('pid') or 'N/A'})"
            )
            sys.exit(0)
        else:
            parser.parse_args(["proxy", "--help"])
            sys.exit(1)
    elif args.command == "config":
        if args.url:
            set_api_url(args.url)
            console.print(f"[green]✓ Saved backend URL: [cyan]{args.url}[/cyan][/green]")
        sys.exit(0)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
