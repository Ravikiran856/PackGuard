"""Pip interception shim for PackGuard laptop install gate."""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from typing import List, Optional

from rich.console import Console

from packguard_agent.approval import wait_for_phone_approval
from packguard_agent.client import PackGuardClient, SessionRequiredError, UnauthorizedError
from packguard_agent.config import clear_cached_session, get_credentials
from packguard_agent.decision_cache import put_cached_decision, save_batch_decisions
from packguard_agent.resolver import resolve_dependency_tree
from packguard_agent.session import (
    OPEN_APP_PROMPT,
    SessionKillWatcher,
    ensure_active_session,
)

console = Console()


def run_real_pip(args: List[str]) -> int:
    """Execute the real system Python pip, preventing recursive shim calls."""
    env = os.environ.copy()
    env["_PACKGUARD_REAL_PIP"] = "1"
    cmd = [sys.executable, "-m", "pip", *args]
    proc = subprocess.run(cmd, env=env)
    return proc.returncode


def _detect_index_overrides(args: List[str]) -> List[str]:
    """Detect CLI `--index-url`/`-i`/`--extra-index-url` or env `PIP_INDEX_URL` overrides."""
    warnings_found: List[str] = []
    for idx, arg in enumerate(args):
        val = None
        flag = None
        if arg in ("-i", "--index-url", "--extra-index-url"):
            flag = arg
            if idx + 1 < len(args):
                val = args[idx + 1]
        elif arg.startswith("--index-url=") or arg.startswith("--extra-index-url="):
            flag, val = arg.split("=", 1)
        if flag:
            if not val or "127.0.0.1" not in val:
                warnings_found.append(f"{flag} {val or ''}".strip())

    for env_key in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL"):
        env_val = os.environ.get(env_key)
        if env_val and "127.0.0.1" not in env_val:
            warnings_found.append(f"{env_key}={env_val}")

    return warnings_found


def handle_pip_command(args: Optional[List[str]] = None) -> int:
    """
    Main interceptor logic:
      1. Non-install commands pass straight through to real pip.
      2. If recursion flag is set, pass straight through.
      3. For `install`, resolve dependency tree and evaluate risk decision.
    """
    if args is None:
        args = sys.argv[1:]

    # 1. Anti-recursion guard
    if os.environ.get("_PACKGUARD_REAL_PIP") == "1":
        return run_real_pip(args)

    # 2. Only intercept `install`
    if not args or args[0] != "install":
        return run_real_pip(args)

    # Extract PackGuard-specific CLI flags
    force = False
    custom_threshold = None
    if "PACKGUARD_THRESHOLD" in os.environ:
        try:
            custom_threshold = float(os.environ["PACKGUARD_THRESHOLD"])
        except ValueError:
            pass

    clean_args: List[str] = []
    i = 1  # Skip 'install' command word
    while i < len(args):
        arg = args[i]
        if arg == "--force":
            force = True
            i += 1
            continue
        if arg == "--packguard-threshold":
            if i + 1 < len(args):
                try:
                    custom_threshold = float(args[i + 1])
                except ValueError:
                    pass
                i += 2
                continue
        clean_args.append(arg)
        i += 1

    # 3. Check linking credentials
    token, email = get_credentials()
    if not token:
        console.print("[bold red][PackGuard][/bold red] Error: Laptop is not linked to PackGuard.")
        console.print("[dim]Run:[/dim] [cyan]packguard login[/cyan]")
        return 1

    # Warn if user attempts custom --index-url or PIP_INDEX_URL override
    overrides = _detect_index_overrides(clean_args)
    if overrides:
        console.print(
            "[bold yellow][PackGuard] WARNING: Custom PyPI index override detected "
            f"({', '.join(overrides)}). Package hashes will still be verified against PackGuard policy.[/bold yellow]"
        )

    # 3b. Check active phone session BEFORE resolving dependencies
    client = PackGuardClient()
    try:
        sess_check = ensure_active_session(client, token)
    except UnauthorizedError as exc:
        console.print(f"[bold red][PackGuard][/bold red] {exc}")
        return 1

    if not sess_check.allowed:
        console.print(f"[bold red][PackGuard][/bold red] {sess_check.message or OPEN_APP_PROMPT}")
        return 1

    watcher: Optional[SessionKillWatcher] = None
    if sess_check.active:
        watcher = SessionKillWatcher(client, token)
        watcher.start()

    try:
        # 4. Resolve full dependency tree without code execution
        console.print("[cyan][PackGuard][/cyan] Resolving dependencies with PyPI...")
        try:
            requested, items = resolve_dependency_tree(clean_args)
        except Exception as exc:
            console.print(f"[bold red][PackGuard][/bold red] Dependency resolution failed: {exc}")
            return 1

        if watcher and watcher.killed.is_set():
            console.print(f"[bold red][PackGuard][/bold red] Session ended ({watcher.ended_by}). {OPEN_APP_PROMPT}")
            return 1

        if not items:
            console.print("[yellow][PackGuard][/yellow] No packages resolved to install.")
            return 0

        # 5. Query backend for install risk decision
        eval_idempotency_key = uuid.uuid4().hex
        try:
            decision = client.evaluate_batch(
                requested=requested,
                items=items,
                token=token,
                threshold=custom_threshold,
                force=force,
                session_token=sess_check.session_token,
                idempotency_key=eval_idempotency_key,
            )
        except SessionRequiredError as exc:
            clear_cached_session()
            console.print(f"[bold red][PackGuard][/bold red] {exc}")
            return 1
        except UnauthorizedError as exc:
            console.print(f"[bold red][PackGuard][/bold red] {exc}")
            return 1
        except Exception as exc:
            console.print(f"[bold red][PackGuard][/bold red] Backend evaluation error: {exc}")
            return 1

        if watcher and watcher.killed.is_set():
            console.print(f"[bold red][PackGuard][/bold red] Session ended ({watcher.ended_by}). Installation aborted.")
            return 1

        verdict = decision.get("verdict", "BLOCK")
        highest_risk = float(decision.get("highest_risk", 0.0))
        threshold = float(decision.get("threshold", 20.0))
        count = len(items)

        # Share ALLOW/BLOCK verdicts with the local PyPI proxy decision cache (no double-scanning)
        save_batch_decisions(decision, items)

        if decision.get("persisted") and decision.get("scan_id"):
            console.print(f"[dim][PackGuard] Evaluation recorded (scan_id={decision['scan_id']}).[/dim]")
        else:
            console.print(
                "[yellow][PackGuard] Warning: Backend did not confirm scan history persistence.[/yellow]"
            )

        # 5b. Interactive phone approval flow when POLICY_MODE=approval
        if verdict == "PENDING_APPROVAL" and not force:
            pending_items = [
                it for it in decision.get("items", []) if it.get("verdict") == "PENDING_APPROVAL"
            ]
            timeout_sec = int(decision.get("approval_timeout_seconds") or 120)
            wait_res = wait_for_phone_approval(
                client=client,
                token=token,
                install_id=str(decision.get("install_id") or ""),
                pending_items=pending_items,
                timeout_seconds=timeout_sec,
                console=console,
            )
            if not wait_res.approved:
                console.print(f"[bold red][PackGuard][/bold red] {wait_res.message}")
                return 1
            verdict = "ALLOW"
            for pit in pending_items:
                sha = str(pit.get("sha256") or "")
                if sha:
                    put_cached_decision(
                        str(pit.get("name") or ""),
                        str(pit.get("version") or ""),
                        sha,
                        verdict="ALLOW",
                        score=float(pit.get("score", 0.0)),
                        reason="Approved on phone",
                        install_id=str(decision.get("install_id") or ""),
                    )
            if watcher and watcher.killed.is_set():
                console.print(f"[bold red][PackGuard][/bold red] Session ended ({watcher.ended_by}). Installation aborted.")
                return 1

        # 6. Act on verdict
        if verdict == "ALLOW" or force:
            if force and verdict != "ALLOW":
                console.print("[bold yellow][PackGuard] WARNING: --force flag used. Overriding security block![/bold yellow]")
            else:
                console.print(
                    f"[bold green][PackGuard][/bold green] Scanned {count} package(s). "
                    f"Highest risk: [bold]{highest_risk:.1f}/100[/bold] (threshold: {threshold:.0f}). Installing..."
                )
            # Proceed with installation via real pip
            return run_real_pip(["install", *clean_args])

        # Verdict is BLOCK
        console.print("\n[bold red][PackGuard] 🛑 INSTALLATION BLOCKED[/bold red]")
        blocked_items = [it for it in decision.get("items", []) if it.get("verdict") == "BLOCK"]
        for bad in blocked_items:
            score = float(bad.get("score", 0.0))
            name = bad.get("name")
            version = bad.get("version")
            console.print(f"[bold red][PackGuard] BLOCKED:[/bold red] [white]{name} {version}[/white] (risk [bold red]{score:.1f}/100[/bold red])")
            
            hard_rule = bad.get("hard_rule_triggered")
            if hard_rule:
                console.print(f"  [red]• Hard Rule Triggered:[/red] {hard_rule}")

            for finding in bad.get("top_findings", []):
                line_str = f":{finding.get('line_number')}" if finding.get("line_number") else ""
                file_str = f" in {finding.get('file_path')}" if finding.get("file_path") else ""
                console.print(f"  • [{finding.get('severity', 'high').upper()}]{file_str}{line_str} — {finding.get('title') or finding.get('category')}")

            for reason in bad.get("reasons", [])[:3]:
                console.print(f"  • {reason}")

        console.print("\n[bold red][PackGuard][/bold red] Nothing was installed.")
        return 1
    finally:
        if watcher:
            watcher.stop()


def main() -> None:
    sys.exit(handle_pip_command())


if __name__ == "__main__":
    main()
