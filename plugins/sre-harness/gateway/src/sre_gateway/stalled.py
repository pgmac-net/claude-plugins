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
from sre_gateway.runner import MAX_RETRIES

if TYPE_CHECKING:
    from sre_gateway.gateway import Session
    from sre_gateway.runner import Release, Runner
    from sre_gateway.store import Conversation

STALLED_MINUTES = 60


def is_stalled(session: Session, now: float) -> bool:
    """Whether nobody and nothing is working an unattended triage that has no record."""
    conv = session.conv
    waiting = session.busy or session.driver is not None or session.indicator is not None or not session.queue.empty()
    unattended = conv.auto and conv.policy == "triage-only" and not conv.incident
    over = conv.ended or conv.archived
    return unattended and not over and not waiting and now - conv.last_active >= STALLED_MINUTES * 60


def retry_sentence(release: Release, now: float) -> str:
    """What the hub is told about the alerts of a triage that has just expired."""
    text = ""
    if release.retry:
        number = max(n for n, _due in release.retry.values())
        wait = max(0, round((min(due for _n, due in release.retry.values()) - now) / 60))
        when = f"in {wait} minutes" if wait else "on the next poll"
        text += f" Its alerts will be triaged again {when} if still unhandled (retry {number} of {MAX_RETRIES})."
    if release.gave_up:
        text += f" It was retried {MAX_RETRIES} times: its alerts will not be triaged again, and nobody has looked."
    return text


class StalledMixin:
    """Mixed into Gateway, which owns the sessions and the hub."""

    runner: Runner | None

    def _remember_alerts(self, conv: Conversation, alerts: list) -> None:
        """Keep the alerts given to an unattended triage that has no record yet, to retry them if it dies."""
        if conv.auto and not conv.drill and not conv.incident:
            conv.alerts += [alert.key for alert in alerts]

    def _cancel_retries(self, conv: Conversation) -> None:
        """A responder has joined: the alerts this triage held are theirs now, so none is retried."""
        if self.runner is not None and conv.alerts:
            self.runner.cancel(conv.alerts)

    async def _retry_note(self, alerts: list) -> str:
        """' (retry 2 of 3; earlier attempt: <link>)' for a triage that retries alerts, or nothing."""
        found = [info for alert in alerts if self.runner and (info := self.runner.retry_of(alert.key))]
        if not found:
            return ""
        thread = next((where for _n, where in found if where), "")
        channel, _, stamp = thread.partition(":")
        link = None
        if stamp:
            with contextlib.suppress(Exception):
                link = await self.chat.permalink(Posted(channel, stamp))
        earlier = f"; earlier attempt: {link}" if link else ""
        return f" (retry {max(n for n, _where in found)} of {MAX_RETRIES}{earlier})"

    def _release_alerts(self, conv: Conversation) -> str:
        """Plan the retries of an expired triage's alerts. Returns the sentence for the hub, or nothing."""
        if self.runner is None or not conv.alerts:
            return ""
        thread = f"{conv.channel}:{conv.thread}" if conv.thread else ""
        return retry_sentence(self.runner.release(conv.alerts, thread), self.runner.now())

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
                f"a message in its thread resumes it.{self._release_alerts(session.conv)}"
            )

    async def _conversation_link(self, session: Session) -> str:
        """' ([thread](url))' for a conversation still in its hub thread, or nothing."""
        conv, link = session.conv, None
        if conv.thread:
            with contextlib.suppress(Exception):
                link = await self.chat.permalink(Posted(conv.channel, conv.thread))
        return f" ({link})" if link else ""
