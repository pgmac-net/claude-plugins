"""An approval request links to what the agent said about it, and to nothing older (homelabia#735)."""

import asyncio

import pytest

from fakes import settle
from sre_gateway.agent import Text
from sre_gateway.chat import Click, Incoming
from test_gateway import OWNER, opened  # pylint: disable=wrong-import-order


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def ask(call: str, description: str = "test: why it runs here"):
    return ("ask", "Bash", {"command": f"touch {call}", "description": description}, call)


async def send(gateway, session, text, ts):
    await gateway.on_message(Incoming(session.conv.channel, OWNER, text, ts))
    await settle()


async def answer(gateway, chat):
    """Approve the open request, and give its link."""
    _place, view, _posted = chat.approvals[-1]
    await gateway.on_click(Click(view.request_id, OWNER, "approve"))
    await settle()
    return view.statement_link


async def test_a_message_is_linked_from_one_request_only(state):
    script = [[Text("I will touch a: nothing else changes."), ask("a"), ask("b"), Text("Now c."), ask("c")]]
    gateway, chat, _t, _r, session, _log = await opened(state, script)
    await send(gateway, session, "go", "50.0")
    links = [await answer(gateway, chat) for _ in range(3)]
    assert len(chat.approvals) == 3
    assert links[0] and links[1] is None and links[2] and links[2] != links[0]
    await gateway.shutdown()


async def test_a_message_from_an_earlier_turn_is_not_linked(state):
    gateway, chat, _t, _r, session, _log = await opened(state, [[Text("I did not run a.")], [ask("b")]])
    await send(gateway, session, "run a", "50.0")
    await send(gateway, session, "run b", "51.0")
    assert await answer(gateway, chat) is None
    await gateway.shutdown()


async def test_a_message_from_before_a_stop_is_not_linked(state):
    never = asyncio.Event()
    gateway, chat, _t, _r, session, _log = await opened(state, [[Text("I will touch a."), ("wait", never)], [ask("b")]])
    await send(gateway, session, "go", "50.0")
    session.turn.cancel()
    await settle()
    await send(gateway, session, "run b", "51.0")
    assert await answer(gateway, chat) is None
    await gateway.shutdown()


async def test_a_call_refused_unasked_leaves_the_message_for_the_next_try(state):
    script = [[Text("I will touch a."), ask("a", description="short"), ask("a")]]
    gateway, chat, _t, _r, session, log = await opened(state, script)
    await send(gateway, session, "go", "50.0")
    assert len(chat.approvals) == 1 and not log["answers"][-1].allow
    assert await answer(gateway, chat)
    await gateway.shutdown()


async def test_requests_made_together_do_not_share_a_message(state):
    gateway, chat, _t, _r, session, _log = await opened(state, [])
    session.last_text = await chat.post(session.place, "I will touch a.")
    made = [asyncio.create_task(gateway.permissions.answer(session, *ask(call)[1:])) for call in ("a", "b")]
    await settle()
    links = [view.statement_link for _place, view, _posted in chat.approvals[-2:]]
    assert len(links) == 2 and sum(link is not None for link in links) == 1
    for task in made:
        task.cancel()
    await asyncio.gather(*made, return_exceptions=True)
    await gateway.shutdown()


async def test_a_message_posted_after_a_request_was_made_is_not_kept_for_the_next(state, monkeypatch):
    gateway, chat, _t, _r, session, _log = await opened(state, [])
    slow, say = asyncio.Event(), gateway._say  # pylint: disable=protected-access

    async def late(place, text, **kwargs):
        await slow.wait()
        return await say(place, text, **kwargs)

    monkeypatch.setattr(gateway, "_say", late)
    posting = asyncio.create_task(gateway._on_event(session, Text("I will touch a.")))  # pylint: disable=protected-access
    await settle()
    asking = asyncio.create_task(gateway.permissions.answer(session, *ask("a")[1:]))
    await settle()
    slow.set()
    await posting
    assert chat.approvals[-1][1].statement_link is None and session.last_text is None
    asking.cancel()
    await asyncio.gather(asking, return_exceptions=True)
    await gateway.shutdown()
