"""Questions asked with /sre: a read-only session in a hub thread that opens no incident (ADR 0022)."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sre_gateway import prompts, questions
from sre_gateway.carry_on import noted
from sre_gateway.chat import Command, Place, Posted
from sre_gateway.notices import QUESTION_BUSY, QUESTION_TURNS
from sre_gateway.session import QUESTION
from sre_gateway.store import Conversation

if TYPE_CHECKING:
    from sre_gateway.chat import ChatAdapter
    from sre_gateway.indicator import IndicatedChat
    from sre_gateway.session import Session, Settings
    from sre_gateway.slots import Slots

log = logging.getLogger(__name__)

ENDED_KEPT = 200


def log_question(session: Session, event: str, *args: Any) -> None:
    """Write one record to a question's log. A failure is reported in status, never raised."""
    if session.qlog is None:
        return
    with noted(log, session, "could not write the question log", "writing the question log"):
        getattr(session.qlog, event)(*args)


@dataclass
class Questions:  # pylint: disable=too-many-instance-attributes
    """Starts a question, and ends it: after its last turn, when idle, or to free its agent."""

    settings: Settings
    chat: ChatAdapter | IndicatedChat
    sessions: dict[str, Session]
    slots: Slots
    # Secrets a question's log must not hold.
    env_values: dict[str, str]
    scrub: Callable[[str], str]
    say: Callable[[Place, str], Awaitable[Posted | None]]
    # A person's name in the chat.
    name: Callable[[str], Awaitable[str]]
    # Starts a conversation's session.
    add: Callable[[Conversation], Session]
    # Stops a session's agent.
    park: Callable[[Session], Awaitable[None]]
    # Tells the busy file that something changed.
    changed: Callable[[], None]
    # The threads of questions that have ended, oldest first.
    _ended: dict[str, None] = field(default_factory=dict)

    @property
    def log_dir(self) -> Path:
        return self.settings.state_dir / "questions"

    def has_ended(self, key: str) -> bool:
        """Whether this thread held a question that is over."""
        return key in self._ended

    async def start(self, command: Command) -> None:
        """'/sre <question>': a read-only session in a hub thread that opens no incident (ADR 0022)."""
        where = Place(command.channel)
        if command.user not in self.settings.responders:
            await self.chat.tell(where, command.user, "Only listed responders can ask the agent.")
            return
        text = command.text.strip()
        if not self.slots.question_room():
            await self.chat.tell(where, command.user, QUESTION_BUSY)
            return
        qlog = questions.QuestionLog(self.log_dir, questions.new_id(), self.env_values)
        try:
            qlog.asked(command.user, text)
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            # A question that left no record is not asked.
            log.exception("could not write the question log")
            await self.chat.tell(where, command.user, "The question could not be recorded, so it was not asked.")
            return
        name = await self.name(command.user)
        posted = await self.chat.post(Place(self.settings.hub), self.scrub(f"{name} asked: {text}"))
        place = Place(self.settings.hub, posted.ts)
        conv = Conversation(
            key=f"{place.channel}:{place.thread}",
            channel=place.channel,
            thread=place.thread,
            started_by=command.user,
            policy=QUESTION,
        )
        session = self.add(conv)
        session.qlog = qlog
        await session.queue.put(prompts.question_message(name, text))

    async def after_turn(self, session: Session) -> None:
        if session.conv.ended:
            return
        session.turns += 1
        if session.turns >= QUESTION_TURNS:
            await self.end(
                session, f"This question reached its limit of {QUESTION_TURNS} turns. Ask again with `/sre`.", "turns"
            )

    async def idled(self, session: Session, seconds: int) -> None:
        """No message came for this long."""
        minutes = max(1, seconds // 60)
        await self.end(
            session, f"This question ended after {minutes} minute(s) with no message. Ask again with `/sre`.", "idle"
        )

    async def end(self, session: Session, notice: str | None, reason: str) -> None:
        """Stop a question for good: its slot is freed, its thread answers only with a pointer to /sre."""
        conv = session.conv
        if conv.ended:
            return
        conv.ended = conv.archived = True
        await self.park(session)
        self.sessions.pop(conv.key, None)
        self.changed()
        self._ended[conv.key] = None
        while len(self._ended) > ENDED_KEPT:
            self._ended.pop(next(iter(self._ended)))
        log_question(session, "ended", reason)
        if notice:
            await self.say(session.place, notice)
        # The worker takes this as its signal to stop.
        await session.queue.put(None)
