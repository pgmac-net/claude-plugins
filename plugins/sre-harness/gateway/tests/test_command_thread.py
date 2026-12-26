"""What the agent runs is shown in one thread; a request is in the channel and copied there (homelabia#720)."""

from __future__ import annotations

import asyncio

import pytest

from fakes import FakeChat, settle
from sre_gateway import command_thread, mentions
from sre_gateway.approvals import WITHDRAWN
from sre_gateway.chat import Click, Incoming, Place
from sre_gateway.command_thread import FIRST_MESSAGE
from sre_gateway.mentions import Mentions
from sre_gateway.store import Store
from test_auto_approve import READ, WRITE, ask, read_rules  # pylint: disable=wrong-import-order
from test_commands import started  # pylint: disable=wrong-import-order
from test_gateway import OTHER, OWNER, TOKEN, make, opened  # pylint: disable=wrong-import-order
from test_runner import only  # pylint: disable=wrong-import-order

pytestmark = pytest.mark.usefixtures("no_pause")
RAN = f"Ran without asking (read-only: grep, head): `{READ}`"


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


@pytest.fixture
def rules(state):
    return read_rules(state)


@pytest.fixture
def no_pause(monkeypatch):
    monkeypatch.setattr(command_thread, "RETRY_SECONDS", 0)


async def turn(state, rules, *steps, chat=None, **kw):
    """An incident in its own channel, after a message that has the agent take these steps."""
    kw |= {"chat": chat} if chat else {}
    gateway, chat, _t, records, session, log = await opened(state, [list(steps)], read_only=rules, **kw)
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "look", "50.0"))
    await settle(60)
    return gateway, chat, records, session, log


def placed(chat, text):
    """Where each post with this text went."""
    return [place for place, said in chat.posts if said == text]


def first_messages(chat):
    return placed(chat, FIRST_MESSAGE)


# --- commands that run without asking ----------------------------------------------------


async def test_a_command_that_ran_is_shown_in_the_thread_not_the_channel(state, rules):
    gateway, chat, _r, session, _log = await turn(state, rules, ask(READ, "t-1"), ask("head -2 notes.md", "t-2"))
    channel, thread = session.conv.channel, session.conv.command_thread
    assert first_messages(chat) == [Place(channel)] and chat.pins == [thread]
    assert placed(chat, RAN) == [Place(channel, thread)]
    in_thread = [text for place, text in chat.posts if place.thread == thread]
    assert ["grep" in in_thread[0], "head -2" in in_thread[1], len(in_thread)] == [True, True, 2], "in order"
    await gateway.shutdown()


async def test_the_working_line_stays_last_in_the_channel(state, rules):
    hold = asyncio.Event()
    gateway, chat, _r, session, _log = await turn(state, rules, ask(READ), ("wait", hold))
    here = [kind for kind, _text, place in chat.timeline if place == Place(session.conv.channel) and kind != "typing"]
    assert here[-1] == "line"
    assert all(place.thread is None for place, _ts, _text in chat.lines[1:])
    hold.set()
    await settle()
    await gateway.shutdown()


async def test_a_command_does_not_wait_for_a_thread_that_hangs(state, rules):
    chat, gate = FakeChat(), asyncio.Event()
    chat.in_thread = gate.wait
    gateway, chat, _r, _s, log = await turn(state, rules, ask(READ, "t-1"), ask("wc -l notes.md", "t-2"), chat=chat)
    assert [answer.allow for answer in log["answers"]] == [True, True]
    assert placed(chat, RAN) == []
    gate.set()
    await settle()
    ran = [text for _place, text in chat.posts if text.startswith("Ran without")]
    assert len(ran) == 2 and ran[0] == RAN, "both arrive, in order"
    await gateway.shutdown()


class SlowStart(FakeChat):
    """Holds back the thread's first message until the gate is open."""

    def __init__(self):
        super().__init__()
        self.gate = asyncio.Event()

    async def post(self, place, text, raw=False):
        if text == FIRST_MESSAGE:
            await self.gate.wait()
        return await super().post(place, text, raw)


async def test_a_command_does_not_wait_for_the_first_message(state, rules):
    gateway, chat, _r, session, log = await turn(state, rules, ask(READ), chat=SlowStart())
    assert only(log["answers"]).allow and session.conv.command_thread == ""
    chat.gate.set()
    await settle()
    assert placed(chat, RAN)[0].thread == session.conv.command_thread != ""
    await gateway.shutdown()


async def test_commands_at_once_make_one_thread_whose_id_is_saved(state, rules):
    gateway, chat, _r, session, _log = await turn(state, rules, chat=SlowStart())
    lines = [f"Ran without asking (rule): `{n}`" for n in range(5)]
    await asyncio.gather(*(gateway.command_thread.ran(session, line) for line in lines))
    await settle()
    chat.gate.set()
    await settle(60)
    assert only(Store(gateway.store.path).load()).command_thread == session.conv.command_thread
    assert len(first_messages(chat)) == 1
    assert [text for place, text in chat.posts if place.thread == session.conv.command_thread] == lines
    await gateway.shutdown()


async def test_the_first_message_shows_nothing_of_the_incident(state, rules):
    gateway, chat, _r, session, _log = await turn(state, rules, ask(READ))
    first = only(text for text in chat.texts() if text == FIRST_MESSAGE)
    assert READ not in first and session.conv.title not in first and session.conv.incident not in first
    await gateway.shutdown()


async def test_a_line_in_the_thread_is_scrubbed(state, rules):
    gateway, chat, _r, _s, _log = await turn(state, rules, ask(f"grep -c {TOKEN} notes.md"))
    assert any("[REDACTED]" in text for text in chat.texts()) and not any(TOKEN in text for text in chat.texts())
    await gateway.shutdown()


# --- restarts --------------------------------------------------------------------------


async def test_after_a_restart_the_same_thread_is_used(state, rules):
    gateway, _c, _r, session, _log = await turn(state, rules, ask(READ))
    thread = session.conv.command_thread
    assert only(Store(gateway.store.path).load()).command_thread == thread
    await gateway.shutdown()
    again, chat, _t, _records = make(state, [[ask(READ)]], {}, read_only=rules)
    again.load()
    await again.on_message(Incoming(session.conv.channel, OWNER, "look", "51.0"))
    await settle(60)
    assert first_messages(chat) == [] and placed(chat, RAN) == [Place(session.conv.channel, thread)]
    await again.shutdown()


async def test_a_restart_before_the_threads_id_was_saved_makes_a_new_one(state, rules):
    gateway, _c, _r, session, _log = await turn(state, rules)
    before = gateway.store.path.read_bytes()
    await gateway.command_thread.ran(session, "Ran without asking (rule): `one`")
    await settle()
    await gateway.shutdown()
    gateway.store.path.write_bytes(before)  # stopped after the post, before the save
    again, chat, _t, _records = make(state, [[ask(READ)]], {}, read_only=rules)
    again.load()
    session = only(again.sessions.values())
    assert session.conv.command_thread == ""
    await again.on_message(Incoming(session.conv.channel, OWNER, "look", "51.0"))
    await settle(60)
    assert len(first_messages(chat)) == 1
    assert placed(chat, RAN) == [Place(session.conv.channel, session.conv.command_thread)]
    await again.shutdown()


async def test_a_shutdown_sends_what_is_waiting(state, rules):
    gateway, chat, _r, session, _log = await turn(state, rules)
    await gateway.command_thread.ran(session, "Ran without asking (rule): `last`")
    await gateway.shutdown()
    assert "Ran without asking (rule): `last`" in chat.texts()
    assert only(Store(gateway.store.path).load()).command_thread


async def test_a_shutdown_does_not_wait_for_a_thread_that_hangs(state, rules, monkeypatch):
    monkeypatch.setattr(command_thread, "FLUSH_SECONDS", 0.01)
    chat = FakeChat()
    chat.in_thread = asyncio.Event().wait
    gateway, *_ = await turn(state, rules, ask(READ, "t-1"), ask(READ, "t-2"), chat=chat)
    async with asyncio.timeout(1):
        await gateway.shutdown()


# --- a thread that fails -----------------------------------------------------------------


async def test_a_thread_that_is_gone_is_replaced_once(state, rules):
    gateway, chat, _r, session, _log = await turn(state, rules, ask(READ))
    old = session.conv.command_thread
    chat.gone_threads.add(old)
    await gateway.command_thread.ran(session, "after")
    await settle()
    new = session.conv.command_thread
    assert new not in ("", old) and placed(chat, "after") == [Place(session.conv.channel, new)]
    await gateway.shutdown()


async def test_a_channel_that_takes_no_thread_shows_commands_itself(state, rules):
    chat = FakeChat(gone_threads={"*"})
    gateway, chat, _r, session, _log = await turn(state, rules, ask(READ, "t-1"), ask(READ, "t-2"), chat=chat)
    assert placed(chat, RAN) == [Place(session.conv.channel)] * 2
    assert len(first_messages(chat)) == 1, "it does not try a new thread for each command"
    await gateway.shutdown()


@pytest.mark.parametrize("failures, in_thread", [(1, True), (2, False)])
async def test_a_passing_failure_is_tried_again_then_shown_in_the_channel(state, rules, failures, in_thread):
    left = [failures]

    async def fail():
        if left[0]:
            left[0] -= 1
            raise RuntimeError("ratelimited")

    chat = FakeChat()
    chat.in_thread = fail
    gateway, chat, _r, session, _log = await turn(state, rules, ask(READ), chat=chat)
    assert (only(placed(chat, RAN)).thread is not None) == in_thread
    assert session.conv.command_thread and len(first_messages(chat)) == 1
    await gateway.shutdown()


async def test_a_line_that_cannot_be_shown_anywhere_is_in_the_status(state, rules):
    class Refusing(FakeChat):
        async def post(self, place, text, raw=False):
            if text.startswith("Ran without") or text == FIRST_MESSAGE:
                raise RuntimeError("platform error")
            return await super().post(place, text, raw)

    gateway, _chat, records, session, log = await turn(state, rules, ask(READ), chat=Refusing())
    assert only(log["answers"]).allow and records[-1].outcome == "auto-approved"
    assert "showing a command that ran" in session.last_problem
    await gateway.shutdown()


# --- approval requests ---------------------------------------------------------------------


async def test_a_request_is_in_the_channel_with_a_copy_in_the_thread(state, rules):
    gateway, chat, _r, session, log = await turn(state, rules, ask(WRITE))
    place, view, card = only(chat.approvals)
    copy_place, copy_view, copy = only(chat.copies)
    assert place == Place(session.conv.channel)
    assert copy_place == Place(session.conv.channel, session.conv.command_thread) and copy_view is view
    await gateway.on_click(Click(view.request_id, OWNER, "approve"))
    await settle()
    assert only(log["answers"]).allow
    said = f"Approved by name-{OWNER}."
    assert sorted(chat.outcomes) == sorted([(card.ts, said), (copy.ts, said)])
    await gateway.shutdown()


async def test_a_copy_made_after_the_answer_shows_it(state, rules):
    class SlowLink(FakeChat):
        """Gives the link to a request only once the gate is open."""

        def __init__(self):
            super().__init__()
            self.gate = asyncio.Event()

        async def permalink(self, posted):
            if self.approvals:
                await self.gate.wait()
            return await super().permalink(posted)

    gateway, chat, _r, _s, log = await turn(state, rules, ask(WRITE), chat=SlowLink())
    await gateway.on_click(Click(only(chat.approvals)[1].request_id, OWNER, "approve"))
    assert chat.copies == []
    chat.gate.set()
    await settle()
    assert only(log["answers"]).allow
    copy = only(chat.copies)[2]
    assert [text for ts, text in chat.outcomes if ts == copy.ts] == [f"Approved by name-{OWNER}."]
    await gateway.shutdown()


async def test_an_expired_request_expires_in_both_places(state, rules):
    gateway, chat, _r, _s, _log = await turn(state, rules, ask(WRITE), ttl=0.05)
    await asyncio.sleep(0.1)
    await settle()
    assert [text for _ts, text in chat.outcomes] == ["Expired with no answer. Nothing ran."] * 2
    await gateway.shutdown()


async def stop(gateway, session, thread=None):
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "stop", "60.0", thread))
    await settle(60)


async def test_a_stop_withdraws_the_card_and_the_copy(state, rules):
    gateway, chat, _r, session, _log = await turn(state, rules, ask(WRITE))
    await stop(gateway, session)
    card, copy = only(chat.approvals)[2], only(chat.copies)[2]
    assert dict(chat.outcomes) == {card.ts: WITHDRAWN, copy.ts: WITHDRAWN}
    await gateway.shutdown()


async def test_a_copy_still_being_posted_at_the_stop_ends_withdrawn(state, rules):
    chat, gate = FakeChat(), asyncio.Event()
    chat.in_thread = gate.wait
    gateway, chat, _r, session, _log = await turn(state, rules, ask(WRITE), chat=chat)
    await stop(gateway, session)
    assert chat.copies == [] and list(chat.closed.values()) == [WITHDRAWN], "the stop does not wait for the copy"
    gate.set()
    await settle()
    copy = only(chat.copies)[2]
    assert [text for ts, text in chat.outcomes if ts == copy.ts] == [WITHDRAWN]
    await gateway.shutdown()


async def test_a_stop_that_overtakes_an_approval_leaves_the_copy_withdrawn(state, rules):
    class SlowCard(FakeChat):
        gate = asyncio.Event()

        async def close_approval(self, posted, view, outcome):
            await self.gate.wait()
            await super().close_approval(posted, view, outcome)

    gateway, chat, _r, session, log = await turn(state, rules, ask(WRITE), chat=SlowCard())
    click = asyncio.create_task(gateway.on_click(Click(only(chat.approvals)[1].request_id, OWNER, "approve")))
    await settle()
    stopping = asyncio.create_task(stop(gateway, session))
    await settle()
    chat.gate.set()
    await asyncio.gather(click, stopping)
    assert not only(log["answers"]).allow
    last = dict(chat.outcomes)
    assert last == {only(chat.approvals)[2].ts: WITHDRAWN, only(chat.copies)[2].ts: WITHDRAWN}
    await gateway.shutdown()


async def test_a_copy_that_hangs_does_not_hold_up_the_answer(state, rules, monkeypatch):
    monkeypatch.setattr(command_thread, "FLUSH_SECONDS", 0.01)
    chat = FakeChat()
    chat.in_thread = asyncio.Event().wait
    gateway, chat, _r, _s, log = await turn(state, rules, ask(WRITE), chat=chat)
    await gateway.on_click(Click(only(chat.approvals)[1].request_id, OWNER, "approve"))
    await settle()
    assert only(log["answers"]).allow
    await gateway.shutdown()


async def test_a_copy_that_failed_is_posted_with_the_outcome(state, rules):
    chat, failing = FakeChat(), [True]

    async def fail():
        if failing[0]:
            raise RuntimeError("platform error")

    chat.in_thread = fail
    gateway, chat, _r, session, _log = await turn(state, rules, ask(WRITE), chat=chat)
    assert chat.copies == [] and "copying an approval request" in session.last_problem
    failing[0] = False
    await gateway.on_click(Click(only(chat.approvals)[1].request_id, OWNER, "deny"))
    await settle()
    copy = only(chat.copies)[2]
    assert [text for ts, text in chat.outcomes if ts == copy.ts] == [f"Denied by name-{OWNER}"]
    await gateway.shutdown()


# --- who is mentioned ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "members, mentioned",
    [
        (frozenset({OWNER, OTHER}), (OWNER,)),  # OTHER is a responder, but cannot answer
        (frozenset({OTHER}), ()),
        (frozenset(), ()),
        (RuntimeError("missing_scope"), ()),
    ],
)
async def test_the_approvers_in_the_channel_are_mentioned(state, rules, members, mentioned):
    gateway, chat, _r, _s, _log = await turn(state, rules, ask(WRITE), chat=FakeChat(member_ids=members))
    assert chat.mentioned == [mentioned], "the request is posted whoever is there"
    await gateway.shutdown()


async def test_a_lookup_that_hangs_mentions_nobody(monkeypatch):
    monkeypatch.setattr(mentions, "LOOKUP_SECONDS", 0.01)

    class Deaf(FakeChat):
        async def members(self, channel):
            await asyncio.Event().wait()

    assert await Mentions(Deaf(), frozenset({OWNER})).in_channel("C1") == ()


async def test_members_are_kept_for_a_while_and_a_failure_for_less():
    now = [0.0]
    chat = FakeChat(member_ids=frozenset({OWNER}))
    who = Mentions(chat, frozenset({OWNER}), clock=lambda: now[0])
    assert [await who.in_channel("C1") for _ in range(3)] == [(OWNER,)] * 3 and chat.member_reads == 1
    now[0] = mentions.KEPT_SECONDS + 1
    chat.member_ids = RuntimeError("ratelimited")
    assert await who.in_channel("C1") == () and chat.member_reads == 2
    chat.member_ids = frozenset({OWNER})
    assert await who.in_channel("C1") == ()
    now[0] += mentions.RETRY_SECONDS + 1
    assert await who.in_channel("C1") == (OWNER,)


async def test_a_request_never_pages_a_crowd():
    crowd = frozenset(f"U0CROWD{n:03d}" for n in range(50))
    found = await Mentions(FakeChat(member_ids=crowd), crowd).in_channel("C1")
    assert len(found) == mentions.MOST


async def test_a_stop_during_the_lookup_withdraws_the_request_before_it_is_posted(state, rules):
    class SlowMembers(FakeChat):
        gate = asyncio.Event()

        async def members(self, channel):
            await self.gate.wait()
            return frozenset({OWNER})

    gateway, chat, records, session, log = await turn(state, rules, ask(WRITE), chat=SlowMembers())
    await stop(gateway, session)
    assert not only(log["answers"]).allow and records[-1].outcome == "withdrawn"
    chat.gate.set()
    await settle()
    assert chat.approvals == [] and chat.copies == [], "nobody is paged for it"
    assert gateway.broker.open_requests == 0
    await gateway.shutdown()


# --- people writing in the thread, and conversations that are a thread -----------------------


async def test_a_message_in_the_thread_reaches_the_agent_and_is_answered_in_the_channel(state, rules):
    gateway, chat, _r, session, log = await turn(state, rules, ask(READ))
    thread, channel = session.conv.command_thread, session.conv.channel
    await gateway.on_message(Incoming(channel, OWNER, "why that one?", "60.0", thread))
    await settle()
    assert log["messages"][-1].endswith("why that one?")
    await gateway.on_message(Incoming(channel, OWNER, "status", "61.0", thread))
    assert chat.posts[-1][0] == Place(channel)
    await gateway.shutdown()


async def test_stop_in_the_thread_stops_the_agent(state, rules):
    gateway, chat, _r, session, log = await turn(state, rules, ask(READ), ask(WRITE))
    await stop(gateway, session, thread=session.conv.command_thread)
    assert not log["answers"][-1].allow and session.driver is None
    notice = only((place, text) for place, text in chat.posts if "stopped the agent" in text)
    assert notice[0] == Place(session.conv.channel)
    await gateway.shutdown()


async def test_an_incident_kept_in_its_hub_thread_has_one_card_and_no_other_thread(state, rules):
    chat = FakeChat(fail_create=True, member_ids=frozenset({OWNER}))
    gateway, chat, _t, _records, session, _log = await opened(
        state, [[ask(READ, "t-1"), ask(WRITE, "t-2")]], read_only=rules, chat=chat
    )
    place = session.place
    await gateway.on_message(Incoming(place.channel, OWNER, "look", "50.0", place.thread))
    await settle(60)
    assert place.thread and placed(chat, RAN) == [place]
    assert only(chat.approvals)[0] == place and chat.mentioned == [(OWNER,)]
    assert chat.copies == [] and first_messages(chat) == []
    await gateway.shutdown()


async def test_a_question_shows_its_commands_in_its_own_thread(state, rules):
    gateway, chat, _t, _log, sre = await started(state, [[ask(READ)]], read_only=rules)
    await sre("sre", "why is web slow?")
    await settle()
    assert only(placed(chat, RAN)).thread is not None and first_messages(chat) == []
    await gateway.shutdown()
