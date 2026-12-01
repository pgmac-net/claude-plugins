"""Unattended triages that stopped before opening a record.

An agent can fail before it opens its incident, on a usage limit for example.
Such a conversation has no record a person could close, so nothing would ever
end it: new alerts would be posted into it instead of starting a triage, and
no security triage would start. After STALLED_MINUTES without work it stops
counting as open.
"""

from __future__ import annotations

import contextlib
import time
from typing import TYPE_CHECKING

from sre_gateway.chat import Posted

if TYPE_CHECKING:
    from sre_gateway.gateway import Session

STALLED_MINUTES = 60


def is_stalled(session: Session, now: float) -> bool:
    """Whether nobody and nothing is working an unattended triage that has no record."""
    conv = session.conv
    waiting = session.busy or session.driver is not None or session.indicator is not None or not session.queue.empty()
    unattended = conv.auto and conv.policy == "triage-only" and not conv.incident
    over = conv.ended or conv.archived
    return unattended and not over and not waiting and now - conv.last_active >= STALLED_MINUTES * 60


class StalledMixin:
    """Mixed into Gateway, which owns the sessions and the hub."""

    async def _expire_stalled(self) -> None:
        for session in list(self.sessions.values()):
            if not is_stalled(session, time.time()):
                continue
            session.conv.ended = True
            self._save()
            link = await self._conversation_link(session)
            await self._announce(
                f"An unattended triage has done nothing for {STALLED_MINUTES} minutes and opened no record{link}. "
                "It no longer holds back new triage. Its problem has not been looked at: "
                "a message in its thread resumes it."
            )

    async def _conversation_link(self, session: Session) -> str:
        """' ([thread](url))' for a conversation still in its hub thread, or nothing."""
        conv, link = session.conv, None
        if conv.thread:
            with contextlib.suppress(Exception):
                link = await self.chat.permalink(Posted(conv.channel, conv.thread))
        return f" ({link})" if link else ""
