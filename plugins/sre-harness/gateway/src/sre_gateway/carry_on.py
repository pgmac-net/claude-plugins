"""Failures the gateway outlives: one chat or record call that fails must not end an incident's session.

A helper that swallows a failure swallows Exception only, so a cancelled task still stops.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable, Coroutine, Iterator
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sre_gateway.chat import ChatAdapter, Posted
    from sre_gateway.indicator import IndicatedChat
    from sre_gateway.session import Session

# From a helper's log call to the 'with' statement that failed: past the helper and contextlib's __exit__.
CALLER = 3


@contextlib.contextmanager
def logged(log: logging.Logger, message: str, level: int = logging.ERROR) -> Iterator[None]:
    """Log a failure of the block, with its traceback, and carry on after it."""
    try:
        yield
    except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
        log.log(level, message, exc_info=True, stacklevel=CALLER)


@contextlib.contextmanager
def noted(log: logging.Logger, session: Session, message: str, doing: str) -> Iterator[None]:
    """As logged, and `status` shows '<doing> failed' as the session's last problem."""
    try:
        yield
    except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
        log.error(message, exc_info=True, stacklevel=CALLER)
        session.last_problem = f"{doing} failed: {type(exc).__name__}"


def in_background(
    tasks: set[asyncio.Task],
    session: Session,
    work: Coroutine[Any, Any, str | None],
    then: Callable[[], None] = lambda: None,
) -> None:
    """Run work that returns its problem, or None, without holding up the turn; `status` shows the problem.

    The task is kept in tasks until it is done, so it is not garbage collected mid-flight.
    """

    async def run() -> None:
        problem = await work
        if problem:
            session.last_problem = problem
        then()

    task = asyncio.create_task(run())
    tasks.add(task)
    task.add_done_callback(tasks.discard)


async def link_to(chat: ChatAdapter | IndicatedChat, posted: Posted) -> str | None:
    """A post's permalink, or None: a missing link never stops what it was for."""
    try:
        return await chat.permalink(posted)
    except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
        return None


async def name_of(chat: ChatAdapter | IndicatedChat, user: str) -> str:
    """A person's name in chat, or their id when it cannot be read."""
    try:
        return await chat.user_name(user)
    except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
        return user
