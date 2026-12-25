"""Whether the gateway has work in flight, for a deploy to read (homelabia#662, ADR 0039).

Recreating the gateway container kills every running agent turn and drops every pending approval:
the approval's future lives in memory, so its buttons go nowhere. Idle incidents are fine, since a
conversation is saved with its session ID and resumes on the next message. So a deploy needs one
fact the chat cannot give it: is anything *busy* (a turn running, an approval waiting, a question
open, a security triage running)?

The gateway writes that to `busy.json` in its state directory whenever it changes and on every
heartbeat. `sre-gateway --busy` reads it. The file holds incident ids and counts, never message or
command text, so the line it prints is safe to show anyone. It is only believed while it and the
heartbeat are both fresh: a file left behind by a crashed gateway says nothing.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from sre_gateway import heartbeat

if TYPE_CHECKING:
    from sre_gateway.session import Session

log = logging.getLogger(__name__)

FILE = "busy.json"
IDLE, BUSY, UNKNOWN = 0, 3, 4
# What an id may contain when it reaches a terminal: an incident id or a short session id.
UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
ID_LIMIT = 40
LISTED = 5


@dataclass(frozen=True)
class Snapshot:
    """What is in flight: turns running (by conversation), approvals, questions and quiet triages."""

    turns: tuple[str, ...] = ()
    approvals: int = 0
    questions: int = 0
    # Security triages with no conversation (homelabia#725). One with a conversation is among the turns.
    triages: int = 0

    @property
    def busy(self) -> bool:
        return bool(self.turns or self.approvals or self.questions or self.triages)


def clean(name: object) -> str:
    """An id cut to the characters an incident or session id has, so it cannot carry anything else."""
    return UNSAFE.sub("", str(name))[:ID_LIMIT]


def write(path: Path, now: float, snapshot: Snapshot) -> None:
    """Record what is in flight at `now`. Atomic, so a reader never sees half a file."""
    body = {
        "written": int(now),
        "turns": [clean(turn) for turn in snapshot.turns],
        "approvals": int(snapshot.approvals),
        "questions": int(snapshot.questions),
        "triages": int(snapshot.triages),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp")
    temp.write_text(json.dumps(body) + "\n", encoding="utf-8")
    os.replace(temp, path)


def read(path: Path, now: float, stale: float = heartbeat.STALE_SECONDS) -> Snapshot | None:
    """What was in flight, or None if the file is missing, unreadable, malformed or older than `stale`."""
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
        written = float(body["written"])
        turns = tuple(clean(turn) for turn in body["turns"])
        approvals, questions = int(body["approvals"]), int(body["questions"])
        triages = int(body.get("triages", 0))  # missing from a file written before 0.55.12
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if now - written > stale or min(approvals, questions, triages) < 0:
        return None
    return Snapshot(turns, approvals, questions, triages)


def summary(snapshot: Snapshot) -> str:
    """One line saying what is in flight, for a person deciding whether to wait."""
    if not snapshot.busy:
        return "idle: nothing in flight"
    parts = []
    if snapshot.turns:
        listed = ", ".join(snapshot.turns[:LISTED]) + (", …" if len(snapshot.turns) > LISTED else "")
        count = len(snapshot.turns)
        parts.append(f"{count} agent turn{'s' if count != 1 else ''} running ({listed})")
    if snapshot.approvals:
        parts.append(f"{snapshot.approvals} approval{'s' if snapshot.approvals != 1 else ''} pending")
    if snapshot.questions:
        parts.append(f"{snapshot.questions} question{'s' if snapshot.questions != 1 else ''} open")
    if snapshot.triages:
        parts.append(f"{snapshot.triages} security triage{'s' if snapshot.triages != 1 else ''} running")
    return "busy: " + ", ".join(parts)


def check(state: Path, now: float) -> tuple[int, str]:
    """(exit code, line) for `sre-gateway --busy`: 0 idle, 3 busy, 4 cannot tell.

    It can tell only when the heartbeat is fresh (the gateway is alive and connected) and so is the
    busy file. Otherwise nothing is known, and a deploy has nothing to protect: a gateway that is not
    beating has no turn a restart could cut off.
    """
    alive, why = heartbeat.healthy(state / heartbeat.FILE, now)
    if not alive:
        return UNKNOWN, f"cannot tell: {why}"
    snapshot = read(state / FILE, now)
    if snapshot is None:
        return UNKNOWN, "cannot tell: no fresh busy file"
    return (BUSY if snapshot.busy else IDLE), summary(snapshot)


@dataclass
class BusyFile:
    """Keeps busy.json saying what this gateway has in flight."""

    path: Path
    sessions: Mapping[str, Session]
    open_requests: Callable[[], int]
    # Security triages running with no conversation.
    quiet_triages: Callable[[], int]
    stopping: Callable[[], bool]

    def in_flight(self) -> Snapshot:
        """Turns running, approvals waiting, questions open and quiet triages: the work a restart would lose."""
        sessions = list(self.sessions.values())
        return Snapshot(
            turns=tuple(s.conv.incident or s.sid for s in sessions if s.busy),
            approvals=self.open_requests(),
            questions=sum(1 for s in sessions if s.question),
            triages=self.quiet_triages(),
        )

    def publish(self) -> None:
        """Write busy.json. Never raises: a deploy guard must not be able to stop a turn.

        Once the gateway is stopping it says idle: what is still running is about to be cut off, and a
        turn unwinding after shutdown must not mark it busy again.
        """
        snapshot = Snapshot() if self.stopping() else self.in_flight()
        try:
            write(self.path, time.time(), snapshot)
        except OSError as exc:
            log.warning("busy state could not be written: %s", type(exc).__name__)

    async def beat(self) -> None:
        """Rewrite busy.json with every heartbeat, so a quiet gateway's file stays fresh."""
        while True:
            self.publish()
            await asyncio.sleep(heartbeat.BEAT_SECONDS)
