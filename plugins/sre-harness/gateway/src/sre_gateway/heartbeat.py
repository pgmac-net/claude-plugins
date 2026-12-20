"""The gateway's liveness file: written while the chat connection is up, read by the container healthcheck.

A live process is not a live gateway: Socket Mode can sit disconnected while the process runs. So the
chat adapter writes the time here every BEAT_SECONDS while its connection reports connected, and
`sre-gateway --healthcheck` fails once the file is older than STALE_SECONDS (ADR 0036).
"""

from __future__ import annotations

import os
from pathlib import Path

FILE = "heartbeat"
BEAT_SECONDS = 30
STALE_SECONDS = 120


def beat(path: Path, now: float) -> None:
    """Record that the connection was up at now. Atomic, so a reader never sees half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp")
    temp.write_text(f"{int(now)}\n", encoding="utf-8")
    os.replace(temp, path)


def age(path: Path, now: float) -> float | None:
    """Seconds since the last beat, or None if there has been none or the file is unreadable."""
    try:
        written = float(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    return max(0.0, now - written)


def healthy(path: Path, now: float, stale: float = STALE_SECONDS) -> tuple[bool, str]:
    """Whether the gateway's chat connection beat recently enough, and a line saying so."""
    seconds = age(path, now)
    if seconds is None:
        return False, "unhealthy: no heartbeat yet"
    if seconds > stale:
        return False, f"unhealthy: last heartbeat {int(seconds)}s ago (limit {int(stale)}s)"
    return True, f"healthy: last heartbeat {int(seconds)}s ago"
