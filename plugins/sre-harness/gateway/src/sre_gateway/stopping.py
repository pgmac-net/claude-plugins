"""A responder stops the agent's turn, whatever it is doing (homelabia#721).

`/incident stop [<id>]`, or `stop` as a whole message in the conversation. In order:

1. pending approval requests are withdrawn and new ones refused, before anything is awaited;
2. the agent is asked to end its turn and its command, and the turn is cancelled if it does not;
3. the agent's process is stopped, so nothing it started on this host is left with it;
4. what became of each open call goes in the audit log, and who stopped it in the timeline;
5. the messages that were waiting go to the agent together. With none, it stays stopped: only a
   responder's message starts it again, never an alert, a retry or a restart.

Nothing the agent had already done is undone.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sre_gateway import harness, prompts
from sre_gateway.agent import ToolCall
from sre_gateway.carry_on import in_background, logged, noted
from sre_gateway.chat import Command, Incoming, Place, Posted
from sre_gateway.session import TRIAGE, Relayed, Stop, channel_session, session_by_id
from sre_gateway.status import code

if TYPE_CHECKING:
    from sre_gateway.approvals import ApprovalBroker
    from sre_gateway.chat import ChatAdapter
    from sre_gateway.indicator import IndicatedChat
    from sre_gateway.security import PrivateRecords
    from sre_gateway.session import Session, Settings
    from sre_gateway.stalled import StalledTriage

log = logging.getLogger(__name__)

StopRecord, StoppedCall = harness.gateway_audit.StopRecord, harness.gateway_audit.StoppedCall
StopRecorder = Callable[[StopRecord], None]

STOP_WORDS = frozenset({"stop", "!stop"})
# How long the agent has to end its turn when asked, before the turn is cancelled.
INTERRUPT_SECONDS = 15
RESPONDERS_ONLY = "Only listed responders can stop an agent."
NOT_HERE = (
    "No conversation has this channel to itself. Name one: `/incident stop <id>`, with an id `/sre status` shows."
)
NOTHING = "Nothing to stop: the agent is not working."
ALREADY = "The agent is already being stopped."
STOPPING = "Stopping the agent. The conversation is told when it has stopped."
# What each outcome of a call means, for people and for the agent.
OUTCOMES = {
    "not-run": "had not started, and will not run",
    "finished": "finished before the stop reached it",
    "interrupted": "interrupted: what it had already changed is not undone, and it may go on at another host",
    "unknown": "cut off with its outcome unknown: check whether it is still running, and what it changed",
}


def after_stop(session: Session, text: str) -> str:
    """A responder's message to the agent. The first after a stop starts with the note about it, and ends it."""
    note, session.conv.stopped = session.conv.stopped, ""
    return f"{note}\n\n{text}" if note else text


def relay(session: Session, text: str) -> None:
    """Tell the agent something no person wrote. A stopped agent hears it with the next responder's message."""
    if session.conv.stopped:
        session.held.append(text)
    else:
        session.queue.put_nowait(Relayed(text))


def outcomes(stop: Stop, refused: set[str]) -> dict[str, str]:
    """What became of each call that was open at the stop."""
    found = {}
    for call_id in stop.calls:
        if call_id in stop.withdrawn or call_id in refused:
            found[call_id] = "not-run"
        elif stop.ended.get(call_id) is False:
            found[call_id] = "finished"
        else:
            found[call_id] = "unknown" if stop.forced and call_id not in stop.ended else "interrupted"
    return found


def summary(found: dict[str, str]) -> str:
    """The outcomes in words, by how many calls had each."""
    counts = Counter(found.values())
    return " ".join(
        f"{counts[name]} call{'s' if counts[name] != 1 else ''} {words}."
        for name, words in OUTCOMES.items()
        if counts[name]
    )


@dataclass(frozen=True)
class Stops:  # pylint: disable=too-many-instance-attributes
    """Stops an agent's turn for a responder, and keeps it stopped until one writes again."""

    settings: Settings
    chat: ChatAdapter | IndicatedChat
    sessions: Mapping[str, Session]
    broker: ApprovalBroker
    stalled: StalledTriage
    private_records: PrivateRecords
    # Writes the stop to the incident's audit log.
    record: StopRecorder | None
    log_question: Callable[..., None]
    scrub: Callable[[str], str]
    save: Callable[[], None]
    say: Callable[[Place, str], Awaitable[Posted | None]]
    # A person's name in the chat.
    name: Callable[[str], Awaitable[str]]
    # Answers a command so that only the asker sees it.
    answer: Callable[[Command, str], Awaitable[None]]
    # Ends a question: (session, what to say in its thread, why, for its log).
    end_question: Callable[[Session, str | None, str], Awaitable[None]]
    _posting: set[asyncio.Task] = field(default_factory=set)

    # --- how a responder asks ------------------------------------------------------------

    async def command(self, command: Command, text: str) -> bool:
        """'/incident stop [<id>]' or '/sre stop [<id>]': whether this was one, and if so, answer it.

        More words are an incident's description (or a question). One unknown word is taken for a mistyped id:
        in a hurry, that must not open an incident.
        """
        words = text.split()
        if not words or words[0].lower() != "stop" or len(words) > 2:
            return False
        named = len(words) == 2
        if command.user not in self.settings.responders:
            await self.answer(command, RESPONDERS_ONLY)
            return True
        session = session_by_id(self.sessions, words[1]) if named else channel_session(self.sessions, command.channel)
        if session is None:
            await self.answer(command, f"No conversation has the id {code(words[1][:80])}." if named else NOT_HERE)
            return True
        await self.stop(session, command.user, lambda reply: self.answer(command, reply))
        return True

    async def heard(self, message: Incoming, session: Session | None) -> bool:
        """'stop' as a whole message, with or without a mention: whether it was one for here, and if so, act on it.

        To an agent that is not working it is an ordinary message: "go on or stop?" must get its answer.
        """
        if message.files or message.text.strip().lower() not in STOP_WORDS:
            return False
        place = Place(message.channel, message.thread)
        if session is None:
            if not (message.mentions_bot and message.thread is None and message.channel == self.settings.hub):
                return False
            # In the hub a mention starts an incident; nobody means one called 'stop'.
            reply = NOT_HERE if message.user in self.settings.responders else RESPONDERS_ONLY
            await self._tell(place, message.user, reply)
            return True
        if not session.handling and session.stopping is None:
            return False
        if message.user not in self.settings.responders:
            await self._tell(place, message.user, RESPONDERS_ONLY)
            return True
        await self.stop(session, message.user, lambda reply: self._tell(place, message.user, reply))
        return True

    async def _tell(self, place: Place, user: str, text: str) -> None:
        with logged(log, "could not answer a stop", logging.WARNING):
            await self.chat.tell(place, user, text)

    # --- the stop ------------------------------------------------------------------------

    async def stop(self, session: Session, user: str, reply: Callable[[str], Awaitable[None]]) -> None:
        """End the turn under way. The worker calls finish once the agent has stopped."""
        if session.stopping is not None or not session.handling:
            await reply(NOTHING if session.stopping is None else ALREADY)
            return
        # Nothing is awaited until the requests are withdrawn and 'stopping' refuses any new one.
        withdrawn = self.broker.withdraw(session.place, f"{user} stopped the agent")
        asked = {p.tool_use_id: ToolCall(p.tool_use_id, p.view.tool, p.tool_input) for p in withdrawn}
        calls = {**session.calls, **asked}
        if session.turn is None:
            doing = "starting"
        elif asked:
            doing = "waiting for an approval"
        else:
            doing = "running a command" if calls else "thinking"
        session.stopping = Stop(user, doing, calls, frozenset(asked))
        # The worker stops the agent's process after the turn: what it left running in the background goes with it.
        session.release_after_turn = True
        log.info("the agent of %s was stopped by %s", session.conv.incident or session.sid, user)
        await asyncio.gather(
            self._interrupt(session, session.stopping),
            self.broker.show_withdrawn(withdrawn),
            reply(STOPPING),
            return_exceptions=True,
        )

    @staticmethod
    async def _interrupt(session: Session, stop: Stop) -> None:
        """Have the agent end its turn; cancel the turn if it does not."""
        turn, driver = session.turn, session.driver
        if turn is None or driver is None:
            return  # not begun: the worker does not begin it
        try:
            async with asyncio.timeout(INTERRUPT_SECONDS):
                await driver.interrupt()
                await asyncio.wait({turn})
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.warning("the agent did not end its turn when asked", exc_info=True)
        if not turn.done():
            stop.forced = True
            turn.cancel()

    async def finish(self, session: Session) -> None:
        """After a stop, with the agent stopped: record it, say so, and hand it the messages that were waiting."""
        stop, conv = session.stopping, session.conv
        if stop is None:
            return
        found = outcomes(stop, session.refused_calls)
        self._record(session, stop, found)
        name = await self.name(stop.by)
        told = summary(found)
        note = prompts.stopped_note(name, told)

        # No await from here until the session is ready for its next message.
        people, relayed, closing = self._waiting(session)
        session.held += relayed
        session.stopping, session.release_after_turn = None, False
        conv.stopped = "" if people else note
        if people:
            session.queue.put_nowait("\n\n".join([note, *people]))
        elif conv.auto and conv.policy == TRIAGE and not conv.incident:
            # Nothing would ever end a triage with no record; its alerts are the responder's now.
            self.stalled.cancel_retries(conv)
            conv.alerts, conv.ended = [], True
        if closing:
            session.queue.put_nowait(None)
        self.save()

        if conv.incident:
            in_background(self._posting, session, self._to_timeline(session, conv.incident, stop, name, told))
        what = "question" if session.question else "agent"
        parts = [f"{name} stopped the {what}, which was {stop.doing}.", told]
        if people:
            parts.append("The messages that were waiting go to it now.")
        elif session.question:
            parts.append("Ask again with `/sre`.")
        else:
            parts.append("It stays stopped until a responder writes here.")
        await self.say(session.place, " ".join(part for part in parts if part))
        if session.question and not people:
            await self.end_question(session, None, "stopped")

    @staticmethod
    def _waiting(session: Session) -> tuple[list[str], list[str], bool]:
        """Empty the queue: (what people wrote, what the gateway relayed, whether the conversation is closing)."""
        items: list[Any] = []
        while not session.queue.empty():
            items.append(session.queue.get_nowait())
        texts = [item for item in items if item is not None]
        people = [text for text in texts if not isinstance(text, Relayed)]
        return people, [text for text in texts if isinstance(text, Relayed)], None in items

    def _record(self, session: Session, stop: Stop, found: dict[str, str]) -> None:
        """Write the stop to the audit log, or to a question's own log."""
        calls = [StoppedCall(call.tool_use_id, call.name, call.input, found[key]) for key, call in stop.calls.items()]
        if session.question:
            self.log_question(
                session,
                "stopped",
                stop.by,
                stop.doing,
                [{"tool_use_id": c.tool_use_id, "outcome": c.outcome} for c in calls],
            )
        elif session.conv.incident and self.record is not None:
            with noted(log, session, "could not record a stop", "recording the stop"):
                self.record(
                    StopRecord(
                        session.conv.incident, session.conv.session_id, stop.by, stop.doing, stop.forced, tuple(calls)
                    )
                )

    async def _to_timeline(self, session: Session, incident: str, stop: Stop, name: str, told: str) -> str | None:
        """A typed entry naming who stopped the agent. Returns the problem, if it could not be posted."""
        text = f"{name} stopped the agent, which was {stop.doing}. {told}".strip()
        try:
            body = harness.timeline.render(
                "decision",
                self.scrub(text),
                harness.sre_common.utc_now(),
                self.settings.timezone,
                harness.audit_hook.head(incident),
            )
            await self.private_records.tracker_for(session).comment(incident, body)
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("could not add a stop to the timeline")
            await self.say(session.place, "The stop could not be added to the incident's timeline.")
            return f"adding the stop to the timeline failed: {type(exc).__name__}"
        return None
