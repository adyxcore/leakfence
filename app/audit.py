"""
LeakFence FlowGuard — in-memory audit store.

Stores privacy-safe audit events (no raw secrets, no full prompts, no full
document text).  Thread-safe for single-process use.

Integration point for Arpit:
    - Call `write_event(event)` to append an event.
    - Call `get_events(limit, tenant_id)` to read events.
    - Replace this module with a real database by keeping the same interface.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any

from app.schemas import AuditEvent

_lock = threading.Lock()
_events: list[AuditEvent] = []
_MAX_EVENTS = 1000  # cap to avoid unbounded memory growth in demo


def write_event(event: AuditEvent) -> None:
    """Append a privacy-safe audit event to the in-memory store."""
    with _lock:
        if len(_events) >= _MAX_EVENTS:
            _events.pop(0)  # drop oldest when at capacity
        _events.append(event)


def get_events(
    limit: int = 50,
    tenant_id: str | None = None,
) -> list[dict[str, Any]]:
    """
    Return recent audit events, optionally filtered by tenant.

    Args:
        limit:     Maximum number of events to return (most recent first).
        tenant_id: If given, return only events for that tenant.

    Returns:
        List of dicts (JSON-serialisable).
    """
    with _lock:
        events = list(_events)

    if tenant_id:
        events = [e for e in events if e.tenant_id == tenant_id]

    return [e.model_dump() for e in reversed(events[-limit:])]


def get_metrics() -> dict[str, Any]:
    """
    Return a simple metrics snapshot from the audit log.

    Integration point for Arpit's metrics module:
        Call `GET /metrics` which calls this function.
        Replace or extend with richer counters as needed.
    """
    with _lock:
        total = len(_events)
        decisions: dict[str, int] = {}
        tool_decisions: dict[str, int] = {}
        total_latency = 0.0

        for e in _events:
            decisions[e.input_decision] = decisions.get(e.input_decision, 0) + 1
            if e.tool_decision:
                tool_decisions[e.tool_decision] = (
                    tool_decisions.get(e.tool_decision, 0) + 1
                )
            total_latency += e.latency_ms

    return {
        "total_requests": total,
        "decisions": decisions,
        "tool_decisions": tool_decisions,
        "avg_latency_ms": round(total_latency / total, 2) if total else 0.0,
    }


def reset() -> None:
    """
    Clear all audit events.  Only used by POST /demo/reset for repeatable demos.
    Never call this in production.
    """
    with _lock:
        _events.clear()
