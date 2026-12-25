"""The agent sessions the gateway may run at once: how many are in use, and which can be taken back."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import TYPE_CHECKING

from sre_gateway.security import SECURITY

if TYPE_CHECKING:
    from sre_gateway.session import Session


class Slots:
    """One slot per agent. A slot is taken before its agent starts, and freed when it stops or did not start."""

    def __init__(self, size: int, sessions: Mapping[str, Session]):
        self.size = size
        self._sessions = sessions
        self._free = asyncio.Semaphore(size)
        # Agents running, and conversations waiting for a slot.
        self.live = 0
        self.waiting = 0

    @property
    def full(self) -> bool:
        return self._free.locked()

    async def take(self) -> None:
        """Wait for a slot and take it."""
        await self._free.acquire()

    def give_back(self) -> None:
        """Free the slot of an agent that did not start."""
        self._free.release()

    def started(self) -> None:
        """The agent of a taken slot is running."""
        self.live += 1

    def stopped(self) -> None:
        """A running agent has stopped: its slot is free."""
        self.live -= 1
        self._free.release()

    def question_room(self) -> bool:
        """Whether a question may take an agent session: only if one is still left for incident work.

        An ended incident's idle agent does not count: a question may reclaim it.
        """
        busy = self.live - len(self.reclaimable(for_question=True))
        return busy + self.waiting + 1 < self.size

    def reclaimable(self, for_question: bool) -> list[Session]:
        """Idle agents that hold a slot without doing work, in the order they are reclaimed.

        Ended incidents first (their work is done), then, unless a question is asking, idle
        security triages (they can wait) and idle questions (a person may still be asking);
        the longest idle first within each.
        """
        idle = [s for s in self._sessions.values() if s.driver is not None and not s.busy]
        ended = [s for s in idle if s.conv.ended and not s.question]
        asked = [] if for_question else [s for s in idle if s.question]
        security = [] if for_question else [s for s in idle if s.conv.origin == SECURITY and not s.conv.ended]
        return [s for group in (ended, security, asked) for s in sorted(group, key=lambda s: s.idle_since)]
