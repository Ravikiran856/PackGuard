"""Interactive approval wait loop & countdown for PENDING_APPROVAL verdicts."""

from __future__ import annotations

from dataclasses import dataclass
import queue
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from rich.console import Console
from rich.live import Live
from rich.text import Text

from packguard_agent.client import PackGuardClient
from packguard_agent.session import handle_agent_event


@dataclass
class ApprovalWaitResult:
    approved: bool
    verdict: str
    message: str


def _fmt_mm_ss(seconds: int) -> str:
    seconds = max(0, int(seconds))
    mins, secs = divmod(seconds, 60)
    return f"{mins}:{secs:02d}"


def wait_for_phone_approval(
    client: PackGuardClient,
    token: str,
    install_id: str,
    pending_items: List[Dict[str, Any]],
    *,
    timeout_seconds: int = 120,
    console: Optional[Console] = None,
    poll_interval: float = 1.0,
) -> ApprovalWaitResult:
    """
    Display a live countdown (`Waiting for approval on your phone... (2:00)`)
    while listening for `decision_ready` (or `session_ended`) on the agent
    event stream. Defaults to DENY when the timer expires.
    """
    out = console or Console()
    for item in pending_items:
        score = float(item.get("score", 0.0))
        parent = item.get("parent")
        via = f" (via {parent})" if parent and parent != item.get("name") else ""
        out.print(
            f"[bold yellow][PackGuard] Approval required:[/bold yellow] "
            f"[white]{item.get('name')}=={item.get('version')}[/white]{via} "
            f"(risk [bold yellow]{score:.1f}/100[/bold yellow])"
        )

    initial_label = f"Waiting for approval on your phone... ({_fmt_mm_ss(timeout_seconds)})"
    # Print initial line explicitly so non-TTY logs and tests always observe exact prompt
    out.print(f"[bold cyan][PackGuard][/bold cyan] {initial_label}")

    events_q: queue.Queue[tuple[str, Dict[str, Any]]] = queue.Queue()
    stop_flag = threading.Event()
    sse_failed = threading.Event()

    def _sse_reader() -> None:
        try:
            for ev_name, ev_data in client.stream_agent_events(
                token=token, timeout=float(max(5, min(timeout_seconds, 30)))
            ):
                if stop_flag.is_set():
                    break
                events_q.put((ev_name, ev_data))
        except Exception:
            sse_failed.set()

    reader_thread = threading.Thread(target=_sse_reader, daemon=True)
    reader_thread.start()

    deadline = time.monotonic() + float(timeout_seconds)
    last_poll = 0.0
    since_ts = time.time() - 5.0
    is_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())

    live_ctx = (
        Live(Text(initial_label, style="cyan"), console=out, refresh_per_second=2, transient=True)
        if is_tty
        else None
    )

    try:
        if live_ctx is not None:
            live_ctx.start()

        while True:
            now_mono = time.monotonic()
            remaining = int(max(0.0, deadline - now_mono))
            if live_ctx is not None:
                live_ctx.update(
                    Text(f"Waiting for approval on your phone... ({_fmt_mm_ss(remaining)})", style="cyan")
                )

            # Drain SSE queue first
            try:
                while True:
                    ev_name, ev_data = events_q.get_nowait()
                    handle_agent_event(ev_name, ev_data)
                    if ev_name == "session_ended":
                        return ApprovalWaitResult(
                            approved=False,
                            verdict="BLOCK",
                            message="Session ended on phone. Installation aborted.",
                        )
                    if ev_name == "decision_ready" and (
                        not ev_data.get("install_id") or ev_data.get("install_id") == install_id
                    ):
                        verdict = str(ev_data.get("verdict") or "BLOCK").upper()
                        if verdict == "ALLOW":
                            return ApprovalWaitResult(
                                approved=True,
                                verdict="ALLOW",
                                message="Approved on your phone.",
                            )
                        return ApprovalWaitResult(
                            approved=False,
                            verdict="BLOCK",
                            message="Installation denied or timed out on your phone.",
                        )
            except queue.Empty:
                pass

            # Fallback/parallel long-poll check in case SSE stream had not opened yet or closed
            if sse_failed.is_set() or (now_mono - last_poll >= poll_interval):
                last_poll = now_mono
                polled = client.poll_agent_events(token=token, since=since_ts, timeout=0.2)
                for ev in polled:
                    ev_ts = float(ev.get("timestamp") or 0.0)
                    if ev_ts > since_ts:
                        since_ts = ev_ts
                    ev_name = str(ev.get("event") or "")
                    ev_data = dict(ev.get("data") or {})
                    handle_agent_event(ev_name, ev_data)
                    if ev_name == "session_ended":
                        return ApprovalWaitResult(
                            approved=False,
                            verdict="BLOCK",
                            message="Session ended on phone. Installation aborted.",
                        )
                    if ev_name == "decision_ready" and (
                        not ev_data.get("install_id") or ev_data.get("install_id") == install_id
                    ):
                        verdict = str(ev_data.get("verdict") or "BLOCK").upper()
                        if verdict == "ALLOW":
                            return ApprovalWaitResult(
                                approved=True,
                                verdict="ALLOW",
                                message="Approved on your phone.",
                            )
                        return ApprovalWaitResult(
                            approved=False,
                            verdict="BLOCK",
                            message="Installation denied or timed out on your phone.",
                        )

            if time.monotonic() >= deadline:
                return ApprovalWaitResult(
                    approved=False,
                    verdict="BLOCK",
                    message="Approval request timed out (default: DENY). Nothing was installed.",
                )

            time.sleep(min(0.25, max(0.05, deadline - time.monotonic())))
    finally:
        stop_flag.set()
        if live_ctx is not None:
            try:
                live_ctx.stop()
            except Exception:
                pass
