"""An alert whose triage died before opening a record is triaged again, a bounded number of times (homelabia#403)."""

from __future__ import annotations

import json
from dataclasses import dataclass

import pytest

from fakes import settle
from sre_gateway.agent import TurnEnd
from sre_gateway.chat import Command, Incoming
from sre_gateway.runner import Runner, RunnerSettings, RunnerState
from sre_gateway.stalled import STALLED_MINUTES
from sre_gateway.store import Store
from test_gateway import HUB, OWNER, start_incident, write_incident  # pylint: disable=wrong-import-order
from test_gateway import make as make_gateway  # pylint: disable=wrong-import-order
from test_runner import NOW, FakeFeed, alert, only, opened_auto  # pylint: disable=wrong-import-order

HOUR = 3600
DEAD = [TurnEnd("s", "API error 429")]


@dataclass
class Clock:
    """Time as the runner sees it; a test moves it on."""

    now: float = NOW

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def make(state, script, log, feed, clock):
    """A gateway with a runner on this clock; returns it, the fake chat and the runner."""
    settings = RunnerSettings(True, [1], 60, 1, 30, 0)
    runner = Runner(settings, feed, RunnerState.load(state / "gateway" / "runner.json"), clock=clock)
    gateway, chat, _tracker, _records = make_gateway(state, script, log, max_sessions=4, runner=runner)
    return gateway, chat, runner


async def poll(gateway):
    await gateway.poll_once()
    await settle(40)


def expire(session):
    """Let an hour pass for this conversation, as the gateway counts it."""
    session.conv.last_active -= STALLED_MINUTES * 60


def hub_starts(chat):
    """The hub's 'triage started' posts, in order, apart from what the dead agents said."""
    return [text for text in chat.texts() if " started for:" in text]


def newest(gateway, *, besides):
    return only(s for s in gateway.sessions.values() if s not in besides)


KEY = alert().key


async def first_dead(state, script, log=None, feed=None, clock=None):
    clock = clock or Clock()
    gateway, chat, runner = make(state, script, log if log is not None else {}, feed or FakeFeed([alert()]), clock)
    await poll(gateway)
    return gateway, chat, runner, clock, only(gateway.sessions.values())


# --- an alert is triaged again ------------------------------------------------------------


async def test_an_expired_triage_whose_alert_is_still_unhandled_is_triaged_again(state):
    log: dict = {}
    gateway, chat, _runner, _clock, first = await first_dead(state, [DEAD, DEAD], log)
    expire(first)
    await poll(gateway)
    second = newest(gateway, besides=[first])
    assert first.conv.ended and second.conv.auto and second.conv.policy == "triage-only"
    assert log["policies"] == ["triage-only", "triage-only"], "the cooldown did not hold the retry back"
    assert "web01/HTTP" in log["messages"][1]
    notice = next(text for text in chat.texts() if "opened no record" in text)
    assert "triaged again" in notice and "retry 1 of 3" in notice
    started = hub_starts(chat)[-1]
    assert "retry 1 of 3" in started and started.endswith("web01/HTTP is CRITICAL [component:shop]: connection refused")
    assert f"https://chat.example.com/{first.conv.channel}/{first.conv.thread}" in started, "it links the earlier one"
    await gateway.shutdown()


async def test_an_alert_that_recovered_is_not_triaged_again(state):
    feed = FakeFeed([alert()])
    gateway, chat, _runner, _clock, first = await first_dead(state, [DEAD, DEAD], feed=feed)
    feed.result = []
    expire(first)
    await poll(gateway)
    assert len(gateway.sessions) == 1 and not any("retry" in text and "started" in text for text in chat.texts())
    await gateway.shutdown()


async def test_a_problem_that_changed_state_is_new_and_not_a_retry(state):
    feed = FakeFeed([alert()])
    log: dict = {}
    gateway, chat, runner, clock, first = await first_dead(state, [DEAD, DEAD], log, feed)
    feed.result = [alert(since=NOW + HOUR - 100)]
    clock.now += HOUR
    expire(first)
    await poll(gateway)
    assert len(gateway.sessions) == 2
    assert "retry" not in hub_starts(chat)[-1] and runner.state.retries[KEY]["ready"] is not None
    await gateway.shutdown()


async def test_a_new_alert_for_the_same_service_is_still_held_by_the_cooldown(state):
    feed = FakeFeed([alert()])
    log: dict = {}
    gateway, _chat, _runner, _clock, first = await first_dead(state, [DEAD, DEAD], log, feed)
    feed.result = [alert(), alert("Ping", since=NOW - 300)]
    expire(first)
    await poll(gateway)
    assert len(gateway.sessions) == 2
    assert "web01/HTTP" in log["messages"][1] and "web01/Ping" not in log["messages"][1]
    await gateway.shutdown()


async def test_alerts_relayed_into_a_triage_that_then_dies_are_triaged_again_too(state):
    feed = FakeFeed([alert()])
    log: dict = {}
    gateway, _chat, _runner, _clock, first = await first_dead(state, [DEAD, DEAD, DEAD], log, feed)
    feed.result = [alert(), alert("Ping", since=NOW - 300)]
    await poll(gateway)
    assert len(gateway.sessions) == 1 and len(first.conv.alerts) == 2
    expire(first)
    await poll(gateway)
    assert len(gateway.sessions) == 2
    assert "web01/HTTP" in log["messages"][-1] and "web01/Ping" in log["messages"][-1]
    await gateway.shutdown()


@pytest.mark.parametrize("case", ["record", "joined", "drill"])
async def test_only_a_triage_that_died_with_no_record_and_no_responder_releases_its_alerts(state, case):
    log: dict = {}
    clock = Clock()
    feed = FakeFeed([] if case == "drill" else [alert()])
    incident = write_incident(state, number=12)
    script = {"record": [opened_auto(incident)], "joined": [DEAD, []], "drill": [DEAD]}[case]
    gateway, _chat, runner = make(state, script, log, feed, clock)
    if case == "drill":
        await gateway.on_command(Command("incident", OWNER, HUB, "drill alert web01/HTTP pretend it broke"))
        await settle(40)
    else:
        await poll(gateway)
    first = only(gateway.sessions.values())
    if case == "joined":
        await gateway.on_message(Incoming(HUB, OWNER, "looking", "9.0", thread=first.conv.thread))
        await settle(40)
    expire(first)
    await poll(gateway)
    assert runner.state.retries == {} and len(gateway.sessions) == 1
    assert first.conv.alerts == [] or case != "drill"
    await gateway.shutdown()


async def test_with_an_incident_open_a_due_retry_is_relayed_like_any_alert(state):
    log: dict = {}
    gateway, chat, runner, _clock, first = await first_dead(state, [DEAD, []], log)
    expire(first)
    await gateway._expire_stalled()  # pylint: disable=protected-access
    await start_incident(gateway, "Shop down")
    person = newest(gateway, besides=[first])
    await poll(gateway)
    assert len(gateway.sessions) == 2 and log["messages"][-1].startswith("[alert] While this incident is open")
    assert any("New alerts while this incident is open" in text for text in chat.texts())
    assert runner.state.retries[KEY]["ready"] is None and person.conv.alerts == []
    await gateway.shutdown()


# --- bounded ----------------------------------------------------------------------------


async def walk_to_pending(state, log, script):
    """Two triages have died: the third is waiting out two hours."""
    gateway, chat, runner, clock, first = await first_dead(state, script, log)
    expire(first)
    clock.now += HOUR
    await poll(gateway)
    second = newest(gateway, besides=[first])
    expire(second)
    clock.now += HOUR
    await poll(gateway)
    return gateway, chat, runner, clock, [first, second]


async def test_three_retries_with_growing_waits_then_one_notice(state):
    log: dict = {}
    gateway, chat, runner, clock, made = await walk_to_pending(state, log, [DEAD] * 4)
    assert len(gateway.sessions) == 2, "the second retry waits two hours"
    assert runner.state.retries[KEY]["failures"] == 2
    assert any("retry 2 of 3" in text and "in 120 minutes" in text for text in chat.texts())
    clock.now += 2 * HOUR - 1
    await poll(gateway)
    assert len(gateway.sessions) == 2
    clock.now += 1
    await poll(gateway)
    assert len(gateway.sessions) == 3 and "retry 2 of 3" in hub_starts(chat)[-1]
    third = newest(gateway, besides=made)
    expire(third)
    clock.now += HOUR
    await poll(gateway)
    assert len(gateway.sessions) == 3
    clock.now += 4 * HOUR - 1
    await poll(gateway)
    assert len(gateway.sessions) == 3
    clock.now += 1
    await poll(gateway)
    assert len(gateway.sessions) == 4 and "retry 3 of 3" in hub_starts(chat)[-1]
    fourth = newest(gateway, besides=[*made, third])
    expire(fourth)
    clock.now += HOUR
    await poll(gateway)
    clock.now += 24 * HOUR
    await poll(gateway)
    await poll(gateway)
    assert len(gateway.sessions) == 4, "three retries is the end"
    assert sum("not be triaged again" in text for text in chat.texts()) == 1
    assert runner.state.retries[KEY]["ready"] is None
    await gateway.shutdown()


async def test_the_count_and_the_wait_survive_a_restart(state):
    log: dict = {}
    gateway, _chat, _runner, clock, _made = await walk_to_pending(state, log, [DEAD] * 4)
    await gateway.shutdown()
    saved = json.loads((state / "gateway" / "runner.json").read_text())["retries"][KEY]
    assert saved["failures"] == 2 and saved["ready"] == clock.now + 2 * HOUR
    again: dict = {}
    second, chat, _runner2 = make(state, [DEAD], again, FakeFeed([alert()]), clock)
    second.load()
    await poll(second)
    assert "policies" not in again, "still waiting after the restart"
    clock.now += 2 * HOUR
    await poll(second)
    assert again["policies"] == ["triage-only"] and "retry 2 of 3" in hub_starts(chat)[-1]
    await second.shutdown()


async def test_a_responder_in_the_dead_thread_cancels_the_pending_retry(state):
    log: dict = {}
    gateway, _chat, runner, clock, made = await walk_to_pending(state, log, [DEAD, DEAD, []])
    await gateway.on_message(Incoming(HUB, OWNER, "I am on it", "9.1", thread=made[1].conv.thread))
    await settle(40)
    assert runner.state.retries[KEY]["ready"] is None
    clock.now += 3 * HOUR
    await poll(gateway)
    assert len(gateway.sessions) == 2
    await gateway.shutdown()


async def test_a_responder_who_joined_after_the_retry_started_cancels_nothing_that_ran(state):
    log: dict = {}
    gateway, _chat, runner, _clock, first = await first_dead(state, [DEAD, DEAD, []], log)
    expire(first)
    await poll(gateway)
    assert len(gateway.sessions) == 2
    await gateway.on_message(Incoming(HUB, OWNER, "late", "9.1", thread=first.conv.thread))
    await settle(40)
    assert len(gateway.sessions) == 2 and runner.state.retries[KEY]["failures"] == 1
    await gateway.shutdown()


# --- state files --------------------------------------------------------------------------


def test_a_runner_state_saved_before_retries_still_loads(tmp_path):
    path = tmp_path / "runner.json"
    path.write_text(json.dumps({"v": 1, "seen": {"a@1": 5.0}, "cooldowns": {"s": 6.0}}))
    loaded = RunnerState.load(path)
    assert loaded.seen == {"a@1": 5.0} and loaded.retries == {}


def test_retries_are_forgotten_with_the_seen_alert(tmp_path):
    path = tmp_path / "runner.json"
    loaded = RunnerState(path)
    loaded.mark([alert()], NOW)
    loaded.release([KEY], "C1:1.0", NOW)
    assert KEY in loaded.retries
    loaded.mark([], NOW + 8 * 86400)
    assert loaded.retries == {}


def test_a_conversation_saved_before_retries_has_no_alerts(tmp_path):
    path = tmp_path / "conversations.json"
    path.write_text(json.dumps({"v": 1, "conversations": [{"key": "C:1", "channel": "C", "auto": True}]}))
    assert Store(path).load()[0].alerts == []
