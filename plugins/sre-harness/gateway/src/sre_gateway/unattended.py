"""Triages that no person asked for: started by an alert or a security finding, triage-only until a responder joins."""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from sre_gateway import harness, prompts
from sre_gateway.carry_on import link_to, noted
from sre_gateway.chat import Command, Incoming, Place, Posted
from sre_gateway.session import CHAT, TRIAGE, open_sessions
from sre_gateway.stopping import relay
from sre_gateway.store import Conversation

if TYPE_CHECKING:
    from sre_gateway.chat import ChatAdapter
    from sre_gateway.commands import Vitals
    from sre_gateway.indicator import IndicatedChat
    from sre_gateway.runner import Alert, Runner
    from sre_gateway.session import Session
    from sre_gateway.stalled import StalledTriage

log = logging.getLogger(__name__)

RUNNER_NAME = "the alert source"
DRILL_ALERT = re.compile(r"^alert\s+(\S+)\s*(.*)$", re.IGNORECASE | re.DOTALL)

PolicyChange = harness.audit.PolicyChange
PolicyRecorder = Callable[[PolicyChange], None]


@dataclass(frozen=True)
class Unattended:
    """Starts a triage-only session, and ends the triage-only rules when a responder speaks."""

    chat: ChatAdapter | IndicatedChat
    stalled: StalledTriage
    # Writes the change of rules to the incident's audit log.
    record: PolicyRecorder | None
    # Starts a conversation's session.
    add: Callable[[Conversation], Session]
    # Stops a session's agent.
    park: Callable[[Session], Awaitable[None]]
    save: Callable[[], None]

    async def start(  # noqa: PLR0913  pylint: disable=too-many-arguments
        self, posted: Posted, message: str, *, drill: bool, started_by: str, token: str, **fields: Any
    ) -> None:
        """A triage-only session in the thread of its hub post."""
        conv = Conversation(
            key=f"{posted.channel}:{posted.ts}",
            channel=posted.channel,
            thread=posted.ts,
            drill=drill,
            started_by=started_by,
            auto=True,
            policy=TRIAGE,
            triage_token=token,
            **fields,
        )
        session = self.add(conv)
        self.save()
        await session.queue.put(message)

    async def joined(self, session: Session, message: Incoming, name: str) -> None:
        """A responder has spoken: the session leaves triage-only, once and for good, on the record."""
        conv = session.conv
        link = await link_to(self.chat, Posted(message.channel, message.ts))
        if conv.incident and self.record is not None:
            with noted(log, session, "could not record the policy change", "recording the policy change"):
                self.record(
                    PolicyChange(conv.incident, conv.session_id, TRIAGE, CHAT, f"{name} ({message.user})", link)
                )
        conv.policy = CHAT
        self.stalled.cancel_retries(conv)
        self.save()
        # The running agent was started with the triage-only rules; the next turn starts it again with the chat rules.
        if session.busy:
            session.release_after_turn = True
        else:
            await self.park(session)
        await self.chat.post(
            session.place,
            f"{name} has joined: this session is no longer triage-only. "
            "Commands outside the allow-list now raise approval requests.",
        )


@dataclass(frozen=True)
class AlertTriage:  # pylint: disable=too-many-instance-attributes
    """Polls the alert source. New alerts go into the open incident, or start one unattended triage."""

    runner: Runner | None
    unattended: Unattended
    stalled: StalledTriage
    sessions: Mapping[str, Session]
    vitals: Vitals
    chat: ChatAdapter | IndicatedChat
    hub: str
    scrub: Callable[[str], str]
    say: Callable[[Place, str], Awaitable[Posted | None]]
    # Says something in the hub.
    announce: Callable[[str], Awaitable[None]]

    async def loop(self) -> None:
        assert self.runner is not None  # noqa: S101 - started only with a runner
        while True:
            await self.poll_once()
            await asyncio.sleep(self.runner.settings.poll_seconds)

    async def poll_once(self) -> None:
        assert self.runner is not None  # noqa: S101 - called only with a runner
        await self.stalled.expire()
        try:
            selection = await self.runner.poll(starting=not open_sessions(self.sessions, drill=False))
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("polling the alert source failed")
            if not self.vitals.source_failing:
                self.vitals.source_failing = True
                await self.announce(f"The alert source could not be read ({type(exc).__name__}); triage is paused.")
            return
        if self.vitals.source_failing:
            self.vitals.source_failing = False
            await self.announce("The alert source is readable again; triage resumes.")
        await self.on_alerts(selection.start)

    async def on_alerts(self, alerts: list[Alert]) -> None:
        """New qualifying problems from one poll: into an open incident, else one new triage, else a notice."""
        if not alerts or self.runner is None:
            return
        lines = [alert.line() for alert in alerts]
        open_now = open_sessions(self.sessions, drill=False)
        if open_now:
            # The newest open incident hears about them; whether they belong to it is the agent's (and people's) call.
            session = open_now[-1]
            await self.say(session.place, "New alerts while this incident is open:\n" + "\n".join(lines))
            relay(session, prompts.alert_in_incident(lines))
            self.stalled.remember_alerts(session.conv, alerts)
        else:
            # Only one unattended triage is ever being worked: while one is open, alerts join it (above).
            # Drills and incidents already closed or dismissed take no part in that choice.
            await self._start(alerts, drill=False)
        self.runner.mark(alerts)

    async def drill(self, command: Command, text: str) -> bool:
        """'/incident drill alert <host>[/check] <text>': whether it was one. It starts a triage as an alert would."""
        alert = DRILL_ALERT.match(text)
        if alert is None:
            return False
        if self.runner is None:
            await self.chat.tell(Place(command.channel), command.user, "This site has no runner configured.")
        else:
            await self._start([self.runner.drill(alert.group(1), alert.group(2).strip())], drill=True)
        return True

    async def _start(self, alerts: list[Alert], drill: bool) -> None:
        lines = [alert.line() for alert in alerts]
        kind = "Drill: unattended triage" if drill else "Unattended triage"
        note = await self.stalled.retry_note(alerts)
        posted = await self.chat.post(Place(self.hub), self.scrub(f"{kind}{note} started for:\n" + "\n".join(lines)))
        await self.unattended.start(
            posted,
            prompts.alert_message(lines, drill),
            drill=drill,
            started_by=RUNNER_NAME,
            token=secrets.token_hex(16),
            alerts=[] if drill else [alert.key for alert in alerts],
        )
