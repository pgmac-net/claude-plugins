"""The command thread: one thread in an incident's channel that holds what the agent ran (homelabia#720).

- A command that runs without asking is shown there, not in the channel.
- An approval request is posted in the channel, with its buttons. A copy without buttons goes in the thread and
  shows the same outcome. So there is always exactly one card that can be answered.

Everything here is sent in the background, in order, one post at a time for each channel: no command and no answer
waits for it, and nothing here decides whether a command runs. A conversation that is itself in a thread (a hub
thread, a question) has no command thread: its notices stay where they are.
"""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from collections.abc import Awaitable, Callable, Coroutine, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sre_gateway.carry_on import in_background, logged, noted
from sre_gateway.chat import ApprovalView, Place, Posted, ThreadGone
from sre_gateway.session import channel_session

if TYPE_CHECKING:
    from sre_gateway.chat import ChatAdapter
    from sre_gateway.indicator import IndicatedChat
    from sre_gateway.session import Session

log = logging.getLogger(__name__)

# Fixed words: the thread's first message shows nothing of the incident or its commands.
FIRST_MESSAGE = (
    "Commands the agent runs are listed in this thread. "
    "A command that needs approval is also asked for in the channel, and is answered there."
)
# The pause before the one retry: a post is most often refused for coming too soon after another.
RETRY_SECONDS = 2
# How long a shutdown waits for what is still to be sent.
FLUSH_SECONDS = 5


@dataclass
class RequestCopy:
    """The thread's copy of one approval request. It has no buttons."""

    view: ApprovalView
    link: str | None
    send: Callable[[RequestCopy], None]
    outcome: str | None = None
    posted: Posted | None = None
    shown: str | None = None

    def close(self, outcome: str) -> None:
        """Show this outcome. The latest one wins, whether or not the copy has been posted yet."""
        self.outcome = outcome
        self.send(self)


@dataclass
class CommandThread:
    chat: ChatAdapter | IndicatedChat
    sessions: Mapping[str, Session]
    scrub: Callable[[str], str]
    save: Callable[[], None]
    # Says something in a conversation that has no command thread.
    say: Callable[[Place, str], Awaitable[Posted | None]]
    # One post at a time for each channel. A lock is taken in the order it is asked for, which keeps posts in order
    # and makes one thread, not two.
    _turns: defaultdict[str, asyncio.Lock] = field(default_factory=lambda: defaultdict(asyncio.Lock))
    _tasks: set[asyncio.Task] = field(default_factory=set)
    # Channels where even a new thread took no reply: their notices go in the channel until a restart.
    _no_thread: set[str] = field(default_factory=set)

    async def ran(self, session: Session, line: str) -> None:
        """Show a command that runs without asking. In a channel of its own, this returns at once."""
        if session.conv.thread is not None:
            await self.say(session.place, line)
            return
        self._later(session, self._notice(session, self.scrub(line)))

    def asked(self, place: Place, view: ApprovalView, link: str | None) -> RequestCopy | None:
        """Copy an approval request to the thread; None where there is no command thread."""
        session = channel_session(self.sessions, place.channel) if place.thread is None else None
        if session is None:
            return None
        copy = RequestCopy(view, link, lambda copy: self._later(session, self._show(session, copy)))
        copy.send(copy)
        return copy

    async def flush(self) -> None:
        """Before a shutdown: send what is waiting, for a few seconds at most."""
        if self._tasks:
            _done, late = await asyncio.wait(set(self._tasks), timeout=FLUSH_SECONDS)
            for task in late:
                task.cancel()

    # --- one post at a time ----------------------------------------------------------

    def _later(self, session: Session, work: Coroutine[Any, Any, None]) -> None:
        async def in_turn() -> None:
            try:
                async with self._turns[session.conv.channel]:
                    await work
            finally:
                work.close()  # when cancelled before its turn came

        in_background(self._tasks, session, in_turn())

    async def _notice(self, session: Session, text: str) -> None:
        with logged(log, "could not post to the command thread; using the channel", logging.WARNING):
            await self._post(session, lambda place: self.chat.post(place, text))
            return
        with noted(log, session, "could not show a command that ran without asking", "showing a command that ran"):
            await self.chat.post(session.place, text)

    async def _show(self, session: Session, copy: RequestCopy) -> None:
        """Post the copy if it is not there yet, then show the latest outcome."""
        with noted(log, session, "could not copy a request to the command thread", "copying an approval request"):
            if copy.posted is None:
                copy.posted = await self._post(
                    session, lambda place: self.chat.post_approval_copy(place, copy.view, copy.link)
                )
            # The outcome can change while it is being shown.
            while copy.outcome is not None and copy.shown != copy.outcome:
                outcome = copy.outcome
                await self.chat.close_approval(copy.posted, copy.view, outcome)
                copy.shown = outcome

    async def _post(self, session: Session, post: Callable[[Place], Awaitable[Posted]]) -> Posted:
        """Post in the thread, trying once more after a passing failure."""
        try:
            return await self._in_thread(session, post)
        except ThreadGone:
            raise
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.warning("a post to the command thread failed; trying again", exc_info=True)
        await asyncio.sleep(RETRY_SECONDS)
        return await self._in_thread(session, post)

    async def _in_thread(self, session: Session, post: Callable[[Place], Awaitable[Posted]]) -> Posted:
        conv = session.conv
        if conv.channel in self._no_thread:
            raise ThreadGone("this channel takes no thread")
        if conv.command_thread:
            try:
                return await post(Place(conv.channel, conv.command_thread))
            except ThreadGone:
                log.warning("the command thread is gone; starting a new one")
                conv.command_thread = ""
        await self._begin(session)
        try:
            return await post(Place(conv.channel, conv.command_thread))
        except ThreadGone:
            self._no_thread.add(conv.channel)
            raise

    async def _begin(self, session: Session) -> None:
        """Make the thread's first message and keep its id. If the gateway stops in between, the next notice makes
        another: the first is left with no replies, and no notice is lost."""
        posted = await self.chat.post(session.place, FIRST_MESSAGE)
        session.conv.command_thread = posted.ts
        with logged(log, "could not save the command thread"):
            self.save()
        with logged(log, "could not pin the command thread", logging.WARNING):
            await self.chat.pin(posted)
