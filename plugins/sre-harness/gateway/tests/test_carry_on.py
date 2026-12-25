"""carry_on: a failure is logged and outlived; a cancelled task still stops (homelabia#717)."""

from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace

import pytest

from sre_gateway.carry_on import link_to, logged, name_of, noted

log = logging.getLogger("test_carry_on")


def test_a_failure_is_logged_with_its_traceback_at_the_callers_line(caplog):
    with logged(log, "could not post", logging.WARNING):
        raise ValueError("boom")
    (record,) = caplog.records
    assert (record.levelname, record.getMessage()) == ("WARNING", "could not post")
    assert record.exc_info[0] is ValueError
    assert record.funcName == "test_a_failure_is_logged_with_its_traceback_at_the_callers_line"


def test_a_noted_failure_is_the_sessions_last_problem(caplog):
    session = SimpleNamespace(last_problem=None)
    with noted(log, session, "could not record it", "recording it"):
        raise KeyError("secret detail")
    assert session.last_problem == "recording it failed: KeyError"
    (record,) = caplog.records
    assert (record.levelname, record.funcName) == ("ERROR", "test_a_noted_failure_is_the_sessions_last_problem")


def test_success_changes_nothing(caplog):
    session = SimpleNamespace(last_problem="earlier")
    with noted(log, session, "m", "d"), logged(log, "m"):
        pass
    assert session.last_problem == "earlier"
    assert not caplog.records


def test_a_cancelled_task_is_not_swallowed():
    session = SimpleNamespace(last_problem=None)
    with pytest.raises(asyncio.CancelledError), noted(log, session, "m", "d"), logged(log, "m"):
        raise asyncio.CancelledError
    assert session.last_problem is None


async def test_a_link_or_a_name_that_cannot_be_read_has_a_fallback():
    async def fail(_what):
        raise RuntimeError("slack is down")

    async def answer(what):
        return f"<{what}>"

    down = SimpleNamespace(permalink=fail, user_name=fail)
    working = SimpleNamespace(permalink=answer, user_name=answer)
    assert (await link_to(down, "p"), await name_of(down, "U1")) == (None, "U1")
    assert (await link_to(working, "p"), await name_of(working, "U1")) == ("<p>", "<U1>")
