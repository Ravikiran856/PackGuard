"""Real-time agent event stream endpoint (SSE + optional long-poll mode)."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Annotated, AsyncGenerator, Optional

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.deps import CurrentAgent
from app.services.event_broker import agent_event_broker

router = APIRouter(prefix="/agent", tags=["agent-events"])


@router.get("/events")
async def stream_agent_events(
    request: Request,
    agent: CurrentAgent,
    mode: Annotated[str, Query(description="'sse' (default) or 'poll'")] = "sse",
    since: Annotated[Optional[float], Query(description="Unix timestamp for missed recent events")] = None,
    timeout: Annotated[float, Query(ge=0.1, le=60.0)] = 20.0,
    max_events: Annotated[Optional[int], Query(ge=1, le=100)] = None,
):
    """
    Stream real-time agent events (`session_started`, `session_ended`, `decision_ready`).
    Supports both SSE (`text/event-stream`) and short long-poll (`mode=poll`).
    """
    if mode == "poll":
        since_ts = since if since is not None else 0.0
        missed = agent_event_broker.get_events_since(agent.agent_id, since_ts)
        if missed:
            return JSONResponse(
                {
                    "events": [
                        {"event": ev.event, "data": ev.data, "timestamp": ev.timestamp}
                        for ev in missed
                    ]
                }
            )
        sub = agent_event_broker.subscribe(agent.agent_id)
        try:
            ev = await asyncio.wait_for(sub[1].get(), timeout=timeout)
            return JSONResponse(
                {
                    "events": [
                        {"event": ev.event, "data": ev.data, "timestamp": ev.timestamp}
                    ]
                }
            )
        except asyncio.TimeoutError:
            return JSONResponse({"events": []})
        finally:
            agent_event_broker.unsubscribe(agent.agent_id, sub)

    async def event_generator() -> AsyncGenerator[str, None]:
        sub = agent_event_broker.subscribe(agent.agent_id)
        emitted = 0
        try:
            # Flush any recent events since requested timestamp
            if since is not None:
                for ev in agent_event_broker.get_events_since(agent.agent_id, since):
                    yield ev.to_sse()
                    emitted += 1
                    if max_events is not None and emitted >= max_events:
                        return

            # Emit an immediate SSE comment so HTTP clients receive response headers right away
            yield f": connected agent_id={agent.agent_id} ts={time.time()}\n\n"

            while True:
                if await request.is_disconnected():
                    break
                try:
                    ev = await asyncio.wait_for(sub[1].get(), timeout=timeout)
                    yield ev.to_sse()
                    emitted += 1
                    if max_events is not None and emitted >= max_events:
                        return
                except asyncio.TimeoutError:
                    if max_events is not None:
                        return
                    yield ": keepalive\n\n"
        finally:
            agent_event_broker.unsubscribe(agent.agent_id, sub)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
