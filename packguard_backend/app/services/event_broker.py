"""In-memory async event broker for real-time agent SSE / long-poll notifications."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class AgentEvent:
    event: str  # "session_started" | "session_ended" | "decision_ready"
    data: Dict[str, Any]
    timestamp: float = field(default_factory=time.time)

    def to_sse(self) -> str:
        payload = json.dumps(self.data, default=str)
        return f"event: {self.event}\ndata: {payload}\n\n"


class AgentEventBroker:
    """
    Lightweight per-agent pub/sub broker supporting async SSE subscribers and
    short-lived buffered event delivery so short reconnects do not miss events.
    """

    def __init__(self) -> None:
        # agent_id -> list of (event_loop, asyncio.Queue)
        self._subscribers: Dict[str, List[Tuple[asyncio.AbstractEventLoop, asyncio.Queue[AgentEvent]]]] = {}
        # Recent events ring buffer per agent (for long-poll / reconnect catchup)
        self._recent: Dict[str, List[AgentEvent]] = {}

    def clear(self) -> None:
        self._subscribers.clear()
        self._recent.clear()

    def subscribe(self, agent_id: str) -> Tuple[asyncio.AbstractEventLoop, asyncio.Queue[AgentEvent]]:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[AgentEvent] = asyncio.Queue()
        self._subscribers.setdefault(agent_id, []).append((loop, q))
        return loop, q

    def unsubscribe(self, agent_id: str, sub: Tuple[asyncio.AbstractEventLoop, asyncio.Queue[AgentEvent]]) -> None:
        subs = self._subscribers.get(agent_id)
        if not subs:
            return
        try:
            subs.remove(sub)
        except ValueError:
            pass
        if not subs:
            self._subscribers.pop(agent_id, None)

    async def publish(self, agent_id: str, event_name: str, data: Dict[str, Any]) -> AgentEvent:
        evt = AgentEvent(event=event_name, data=data)
        history = self._recent.setdefault(agent_id, [])
        history.append(evt)
        if len(history) > 50:
            del history[:-50]

        for loop, q in list(self._subscribers.get(agent_id, [])):
            if loop.is_closed():
                continue
            try:
                if loop == asyncio.get_running_loop():
                    await q.put(evt)
                else:
                    loop.call_soon_threadsafe(q.put_nowait, evt)
            except Exception:
                pass
        return evt

    def get_events_since(self, agent_id: str, since_ts: float) -> List[AgentEvent]:
        return [ev for ev in self._recent.get(agent_id, []) if ev.timestamp > since_ts]


agent_event_broker = AgentEventBroker()
