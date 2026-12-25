"""Warnings before the agent's account reaches a usage limit (homelabia#700)."""

from __future__ import annotations

import asyncio
import json
import time

import pytest

from fakes import FakeChat, settle
from sre_gateway import harness
from sre_gateway.agent import Limit, Text, TurnEnd
from sre_gateway.chat import Command, Incoming
from sre_gateway.limit_warnings import FILE, LimitWarnings, level_of, warning_text
from sre_gateway.models import ModelChoice
from test_gateway import HUB, OWNER, make, open_events, write_incident  # pylint: disable=wrong-import-order
from test_security import issue, poll  # pylint: disable=wrong-import-order
from test_security import make as make_security  # pylint: disable=wrong-import-order

NOW = 1_800_000_000
LATER = NOW + 3600


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def limit(used, kind="weekly", status="ok", resets_at=LATER):
    return Limit(kind, status, used, resets_at)


# --- what is due -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("found", "level"),
    [
        (limit(0.0), 0),
        (limit(0.7999), 0),
        (limit(0.8), 80),
        (limit(0.9499), 80),
        (limit(0.95), 95),
        (limit(1.0, status="rate-limited"), 95),
        (limit(None, status="rejected"), 95),
        (limit(None, status="allowed_warning"), 80),
        (limit(0.5, status="allowed_warning"), 0),  # the level is ours where the share is known
        (limit(None), 0),
    ],
)
def test_the_level_a_limit_has_passed(found, level):
    assert level_of(found) == level


def test_each_level_warns_once(tmp_path):
    sent = LimitWarnings(tmp_path / FILE)
    said = []
    for used in (0.5, 0.8, 0.85, 0.94, 0.95, 0.99, 1.0):
        for found in sent.due("opencode-go", [limit(used)], NOW):
            sent.mark("opencode-go", found)
            said.append(used)
    assert said == [0.8, 0.95]


def test_a_jump_past_both_levels_warns_once(tmp_path):
    sent = LimitWarnings(tmp_path / FILE)
    assert sent.due("opencode-go", [limit(0.97)], NOW) == [limit(0.97)]
    sent.mark("opencode-go", limit(0.97))
    assert not sent.due("opencode-go", [limit(0.98)], NOW)


def test_a_limit_warns_again_after_it_resets(tmp_path):
    sent = LimitWarnings(tmp_path / FILE)
    sent.mark("opencode-go", limit(0.96))
    after = limit(0.81, resets_at=LATER + 7200)
    assert sent.due("opencode-go", [after], LATER + 60) == [after]


def test_a_limit_that_falls_back_warns_again_when_it_rises(tmp_path):
    sent = LimitWarnings(tmp_path / FILE)
    sent.mark("opencode-go", limit(0.96))
    assert not sent.due("opencode-go", [limit(0.85)], NOW)
    assert sent.due("opencode-go", [limit(0.95)], NOW) == [limit(0.95)]
    assert not sent.due("opencode-go", [limit(0.1)], NOW)
    assert sent.due("opencode-go", [limit(0.8)], NOW) == [limit(0.8)]


def test_a_limit_heard_of_before_it_reset_says_nothing(tmp_path):
    assert not LimitWarnings(tmp_path / FILE).due("claude-code", [limit(0.99, resets_at=NOW)], NOW)


def test_limits_and_agents_are_told_apart(tmp_path):
    sent = LimitWarnings(tmp_path / FILE)
    sent.mark("opencode-go", limit(0.96))
    assert sent.due("opencode-go", [limit(0.8, "monthly")], NOW)
    assert sent.due("claude-code", [limit(0.8)], NOW)


def test_what_was_sent_survives_a_restart(tmp_path):
    sent = LimitWarnings(tmp_path / FILE)
    sent.mark("opencode-go", limit(0.82))
    sent.mark("opencode-go", limit(0.82, "monthly", resets_at=None))
    sent.save()
    again = LimitWarnings.load(tmp_path / FILE)
    assert again.sent == sent.sent
    assert not again.due("opencode-go", [limit(0.9), limit(0.9, "monthly", resets_at=None)], NOW)


@pytest.mark.parametrize("text", ["", "{", "[]", '{"a": 1}', '{"a": {}}', '{"a": {"level": "x"}}'])
def test_an_unreadable_record_is_treated_as_empty(tmp_path, caplog, text):
    (tmp_path / FILE).write_text(text, encoding="utf-8")
    assert not LimitWarnings.load(tmp_path / FILE).sent
    assert "could not read which limit warnings were sent" in caplog.text


def test_no_record_yet_is_not_a_problem(tmp_path, caplog):
    assert not LimitWarnings.load(tmp_path / FILE).sent
    assert not caplog.text


def test_what_a_warning_says():
    assert warning_text("opencode-go", limit(0.829)) == (
        "OpenCode Go's weekly limit is 82% used. It resets 2027-01-15 09:00 UTC. "
        "When a limit is used up, agents stop answering until it resets."
    )
    assert "Claude Code's five hour limit is nearly used up. When" in warning_text(
        "claude-code", limit(None, "five_hour", "allowed_warning", None)
    )
    assert "limit is used up. It resets" in warning_text("opencode-go", limit(1.0, status="rate-limited"))


# --- through the gateway ---------------------------------------------------------------------------------


class Provider:
    """The provider's limits: what it says now, and how often it was asked."""

    def __init__(self, used=0.0):
        self.used, self.asked = used, 0
        self.resets_at = int(time.time()) + 3600
        self.gate: asyncio.Event | None = None

    async def read(self):
        self.asked += 1
        if self.gate is not None:
            await self.gate.wait()
        if self.used is None:
            raise RuntimeError("down")
        return [Limit("weekly", "ok", self.used, self.resets_at)]

    def models(self):
        return ModelChoice("opencode-go", "a", limits_reader=self.read)


class HalfDeafChat(FakeChat):
    """A chat that refuses warnings in some channels."""

    refuses: frozenset = frozenset()

    async def post(self, place, text, raw=False):
        if "limit is" in text and place.channel in self.refuses:
            raise RuntimeError("platform error")
        return await super().post(place, text, raw)


def warned(chat):
    """The channels warned, in order."""
    return [place.channel for place, text in chat.posts if "When a limit is used up" in text]


async def opened(state, provider, script=(), **kwargs):
    incident = write_incident(state, 7)
    kwargs.setdefault("agent", "opencode-go")
    kwargs.setdefault("chat", HalfDeafChat())
    kwargs.setdefault("models", provider.models())
    gateway, chat, _t, _r = make(state, [open_events(incident), *script], {}, **kwargs)
    await gateway.on_message(Incoming(HUB, OWNER, "web is down", "7.5", mentions_bot=True))
    await settle()
    session = next(s for s in gateway.sessions.values() if s.conv.incident == incident["id"])
    return gateway, chat, session


async def say(gateway, session, ts):
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "check", ts))
    await settle()


async def test_a_turn_that_passes_a_level_warns_the_main_channel_and_the_incident(state):
    provider = Provider(0.5)
    gateway, chat, session = await opened(state, provider)
    assert provider.asked and not warned(chat)
    provider.used = 0.81
    await say(gateway, session, "9.1")
    assert warned(chat) == [HUB, session.conv.channel]
    await say(gateway, session, "9.2")
    assert len(warned(chat)) == 2
    provider.used = 0.96
    await say(gateway, session, "9.3")
    assert warned(chat) == [HUB, session.conv.channel] * 2
    await gateway.shutdown()


async def test_a_start_warns_before_the_turn_ends(state):
    provider, going = Provider(0.9), asyncio.Event()
    gateway, chat, _t, _r = make(state, [[("wait", going)]], {}, agent="opencode-go", models=provider.models())
    await gateway.on_message(Incoming(HUB, OWNER, "web is down", "7.5", mentions_bot=True))
    await settle()
    assert warned(chat) == [HUB]  # still a thread there: said once, not twice
    going.set()
    await settle()
    assert provider.asked == 2 and warned(chat) == [HUB]
    await gateway.shutdown()


async def test_a_question_warns_the_main_channel_only(state):
    provider = Provider(0.9)
    gateway, chat, _t, _r = make(state, [[Text("fine")]], {}, agent="opencode-go", models=provider.models())
    await gateway.on_command(Command("sre", OWNER, HUB, "is all well?"))
    await settle()
    assert provider.asked and warned(chat) == [HUB]
    await gateway.shutdown()


async def test_a_closed_incident_is_not_told(state):
    provider = Provider(0.1)
    gateway, chat, session = await opened(state, provider)
    provider.used, session.conv.ended = 0.9, True
    gateway.limit_watch.check(session)
    await settle()
    assert warned(chat) == [HUB]
    await gateway.shutdown()


async def test_a_restart_does_not_repeat_a_warning(state):
    provider = Provider(0.9)
    gateway, chat, session = await opened(state, provider)
    assert warned(chat)
    await gateway.shutdown()
    again, chat, _t, _r = make(state, [[Text("ok")]], {}, agent="opencode-go", models=provider.models())
    again.load()
    asked = provider.asked
    await say(again, session, "9.1")
    assert provider.asked > asked and not warned(chat)
    await again.shutdown()


async def test_a_slow_lookup_never_holds_a_turn_and_is_not_run_twice_at_once(state):
    provider = Provider(0.9)
    provider.gate = asyncio.Event()
    gateway, chat, session = await opened(state, provider, [[Text("one")], [Text("two")]])
    await say(gateway, session, "9.1")
    await say(gateway, session, "9.2")
    assert {"one", "two"} <= set(chat.texts())
    assert provider.asked == 1 and not warned(chat)
    provider.gate.set()
    await settle()
    assert provider.asked == 2  # the checks that waited became one
    assert warned(chat).count(HUB) == 1
    await gateway.shutdown()


async def test_unreadable_limits_say_nothing_in_chat(state, caplog):
    gateway, chat, session = await opened(state, Provider(None), [[Text("still here")]])
    await say(gateway, session, "9.1")
    assert "still here" in chat.texts() and not warned(chat)
    assert not any("limit" in text for text in chat.texts())
    assert "could not read the account's limits" in caplog.text
    await gateway.shutdown()


async def test_a_warning_nobody_got_is_tried_again(state):
    provider = Provider(0.1)
    gateway, chat, session = await opened(state, provider)
    provider.used, chat.refuses = 0.9, frozenset({HUB, session.conv.channel})
    await say(gateway, session, "9.1")
    assert not gateway.limit_watch.warnings.sent
    chat.refuses = frozenset({HUB})  # one place is enough
    await say(gateway, session, "9.2")
    chat.refuses = frozenset()
    await say(gateway, session, "9.3")
    assert warned(chat) == [session.conv.channel]
    await gateway.shutdown()


async def test_a_record_that_cannot_be_saved_does_not_repeat_in_this_run(state, monkeypatch, caplog):
    write = harness.private_files.write_private

    def full(path, data):
        if path.name == FILE:
            raise OSError("disk full")
        write(path, data)

    provider = Provider(0.1)
    gateway, chat, session = await opened(state, provider)
    monkeypatch.setattr("sre_gateway.harness.private_files.write_private", full)
    provider.used = 0.9
    await say(gateway, session, "9.1")
    await say(gateway, session, "9.2")
    assert warned(chat) == [HUB, session.conv.channel]
    assert "could not save which limit warnings were sent" in caplog.text
    await gateway.shutdown()


async def test_claude_codes_limits_warn_as_reported_in_the_turn(state):
    found = Limit("five_hour", "allowed_warning", 0.82, int(time.time()) + 3600)
    gateway, chat, session = await opened(
        state, Provider(), [[found, TurnEnd("s")]], agent="claude-code", models=ModelChoice("claude-code", None)
    )
    await say(gateway, session, "9.1")
    assert warned(chat) == [HUB, session.conv.channel]
    assert any(text.startswith("Claude Code's five hour limit is 82% used. It resets") for text in chat.texts())
    await gateway.shutdown()


async def test_an_agent_that_reports_no_limits_never_warns(state):
    gateway, chat, session = await opened(state, Provider(0.99), agent="pi", models=ModelChoice("pi", None))
    await say(gateway, session, "9.1")
    assert not warned(chat) and not (state / "gateway" / FILE).exists()
    await gateway.shutdown()


async def test_a_quiet_security_batch_warns_the_main_channel(state):
    found = Limit("five_hour", "allowed", 0.96, int(time.time()) + 3600)
    gateway, chat, *_ = make_security(state, [[found, TurnEnd("s")]], {}, [issue()])
    await poll(gateway)
    assert warned(chat) == [HUB]
    assert json.loads((state / "gateway" / FILE).read_text())["claude-code:five_hour"]["level"] == 95
    await gateway.shutdown()


async def test_nothing_is_checked_once_the_gateway_is_stopping(state):
    provider = Provider(0.1)
    gateway, _chat, session = await opened(state, provider)
    await gateway.shutdown()
    asked = provider.asked
    gateway.limit_watch.check(session)
    await settle()
    assert provider.asked == asked
