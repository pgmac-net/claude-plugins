"""Security triage in the gateway: quiet and urgent batches, pacing, and staying out of outage work."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from fakes import settle
from sre_gateway import harness, prompts, questions
from sre_gateway.agent import Text, ToolCall, ToolOutput, TurnEnd
from sre_gateway.chat import Click, Command, Incoming
from sre_gateway.models import ModelChoice
from sre_gateway.runner import Runner, RunnerSettings, RunnerState
from sre_gateway.security import HOLD_NOTICE_SECONDS, NO_CONVERSATION, SECURITY, SecurityDesk, SecurityState
from sre_gateway.stalled import STALLED_MINUTES
from sre_gateway.store import Store
from sre_gateway.tracker import GhTracker, PublicRecord
from test_gateway import HUB, OWNER, TOKEN, start_incident, write_incident  # pylint: disable=wrong-import-order
from test_gateway import make as make_gateway  # pylint: disable=wrong-import-order
from test_images import share_events, spool  # pylint: disable=wrong-import-order
from test_runner import FakeFeed as AlertFeed  # pylint: disable=wrong-import-order
from test_runner import alert, only, opened_auto  # pylint: disable=wrong-import-order

ZONE = "Australia/Brisbane"
NOW = int(datetime(2026, 12, 1, 23, 30, tzinfo=ZoneInfo(ZONE)).timestamp())
st = harness.security_triage


def issue(number=1, project="host-a", priority="high", triaged=False):
    return st.Issue(
        repo="example/tracker",
        number=number,
        title="<!channel> hostile title",
        fingerprint=f"dt:{project}:V-{number}",
        severity="high",
        priority=priority,
        component="lib",
        exposure="public",
        epss=0.1,
        kev=False,
        created="2026-11-29T00:00:00Z",
        triaged=triaged,
    )


class FakeSource:
    def __init__(self, issues):
        self.found = list(issues)
        self.drills = {}
        self.fail = False

    async def issues(self):
        if self.fail:
            raise harness.sre_common.SiteError("no route")
        return list(self.found)

    async def drill_issue(self, ref):
        if ref not in self.drills:
            raise harness.sre_common.SiteError(f"{ref} is not a drill issue")
        return self.drills[ref]


class Clock:
    def __init__(self):
        self.now = NOW

    def __call__(self):
        return self.now


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def make(state, script, log, issues, **overrides):
    clock = Clock()
    desk = SecurityDesk(
        {**st.DEFAULTS, "owner": "example", "trusted_authors": ["bot-owner"], **overrides.pop("config", {})},
        FakeSource(issues),
        SecurityState.load(state / "gateway" / "security.json"),
        timezone=ZONE,
        log_dir=state / "gateway" / "security",
        clock=clock,
    )
    overrides.setdefault("max_sessions", 2)
    gateway, chat, tracker, records = make_gateway(state, script, log, security=desk, **overrides)
    return gateway, chat, desk, clock, tracker, records


async def poll(gateway):
    await gateway.security_triage.poll_once()
    await settle(40)


def submits(gateway_desk, *refs):
    """A script step that records what submit would have."""

    class Submit:  # pylint: disable=too-few-public-methods
        async def wait(self):
            (token,) = gateway_desk["desk"].running
            data = st._read(token)  # pylint: disable=protected-access
            for ref in refs:
                data["submitted"][ref] = f"https://github.com/{ref.replace('#', '/issues/')}#c1"
            st._write(token, data)  # pylint: disable=protected-access

    return ("wait", Submit())


# --- quiet ---------------------------------------------------------------------------


async def test_a_quiet_batch_posts_one_hub_line_and_nothing_the_agent_said(state):
    box, log = {}, {}
    script = [[Text("agent words"), submits(box, "example/tracker#1")]]
    gateway, chat, desk, _clock, _tracker, _records = make(state, script, log, [issue(1), issue(2)])
    box["desk"] = desk
    await poll(gateway)
    assert log["policies"] == ["quiet"]
    assert len(log["security"][0]) == 32
    (started_line,), ((_ts, text),) = chat.texts(), chat.edits
    assert "host-a started: " in started_line and "https://github.com/example/tracker/issues/2" in started_line
    assert "host-a: 1 of 2 issue(s) commented" in text
    assert "https://github.com/example/tracker/issues/1#c1" in text
    for said in (started_line, text):
        assert "agent words" not in said and "hostile" not in said
    assert gateway.sessions == {} and chat.channels == [] and chat.lines == []
    assert not desk.running and log["stops"] == 1
    assert st.read_batch(log["security"][0]) is None, "its right to comment ended"
    await gateway.shutdown()


async def test_the_agent_is_given_references_never_titles(state):
    log = {}
    gateway, *_ = make(state, [[]], log, [issue()])
    await poll(gateway)
    assert "example/tracker#1" in log["messages"][0] and "hostile" not in log["messages"][0]
    await gateway.shutdown()


async def test_a_quiet_session_refuses_and_logs_every_other_call(state):
    log = {}
    call = {"command": f"gh issue comment 1 --body {TOKEN}"}
    script = [[ToolCall("t", "Bash", call), ("ask", "Bash", call, "t"), ToolOutput("t", "x", True)]]
    gateway, chat, desk, *_ = make(state, script, log, [issue()], env_values={TOKEN: "bot_token"})
    await poll(gateway)
    assert log["answers"][0].allow is False and chat.approvals == []
    (path,) = desk.log_dir.glob("q-*.jsonl")
    events = [json.loads(line)["event"] for line in path.read_text().splitlines()]
    assert events == ["asked", "attempt", "refused", "complete", "ended"]
    assert questions.verify(path) and TOKEN not in path.read_text()
    await gateway.shutdown()


async def test_a_turn_that_fails_is_reported_and_frees_the_slot(state):
    log = {"fail_starts": 1}
    gateway, chat, desk, *_ = make(state, [], log, [issue()])
    await poll(gateway)
    assert any("It did not finish: RuntimeError" in text for text in chat.texts())
    assert "Security triage paused until" in chat.texts()[-1]
    assert not desk.running
    assert gateway.slots.live == 0 and not gateway.slots.full
    await gateway.shutdown()


async def test_a_turn_error_is_reported(state):
    gateway, chat, *_ = make(state, [[TurnEnd("s", "usage limit")]], {}, [issue()])
    gateway.settings.state_dir.mkdir(parents=True, exist_ok=True)
    await poll(gateway)
    assert any("0 of 1 issue(s) commented" in text for text in chat.texts())
    await gateway.shutdown()


async def test_a_reply_under_the_hub_line_is_not_a_conversation(state):
    gateway, chat, desk, *_ = make(state, [[]], {}, [issue()])
    await poll(gateway)
    key = only(desk.threads)
    await gateway.on_message(Incoming(HUB, OWNER, "why?", "9.0", thread=key.partition(":")[2]))
    assert chat.told == [(OWNER, NO_CONVERSATION)] and gateway.sessions == {}
    await gateway.shutdown()


# --- urgent --------------------------------------------------------------------------


async def test_an_urgent_batch_is_one_unattended_triage_of_its_own_origin(state):
    incident = write_incident(state, number=12)
    log = {}
    script = [opened_auto(incident)]
    gateway, chat, desk, *_ = make(state, script, log, [issue(1, priority="urgent"), issue(2, priority="urgent")])
    await poll(gateway)
    await settle(40)
    session = only(gateway.sessions.values())
    assert session.conv.origin == SECURITY and session.conv.project == "host-a"
    assert session.conv.policy == "triage-only" and session.conv.incident == incident["id"]
    assert log["policies"] == ["triage-only"] and log["security"] == [session.conv.triage_token]
    assert "incident.py open --auto" in log["messages"][0]
    assert session.driver is None, "parked after its turn"
    assert not desk.running and kept(session)["closed"] and kept(session)["incident"] == incident["id"]
    assert any("No triage comment was left on: example/tracker#1, example/tracker#2" in t for t in chat.texts())
    await gateway.shutdown()


def kept(session):
    """What is recorded of a conversation's batch."""
    return st._read(session.conv.triage_token)  # pylint: disable=protected-access


async def test_a_responder_ends_triage_only_and_may_have_comments_updated(state):
    incident = write_incident(state, number=12)
    log = {}
    gateway, *_ = make(state, [opened_auto(incident), []], log, [issue(priority="urgent")])
    await poll(gateway)
    session = only(gateway.sessions.values())
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "looking", "8.0"))
    await settle(40)
    assert log["policies"] == ["triage-only", "chat"]
    assert log["security"] == [session.conv.triage_token] * 2 and log["triage"][1] is None
    assert log["private"] == [True, True], "still private once a responder is in it"
    await gateway.shutdown()


async def test_an_update_after_joining_asks_an_approver(state):
    incident = write_incident(state, number=12)
    log = {}
    call = {
        "command": f"uv run {harness.SCRIPTS}/security_triage.py update --issue example/tracker#1 --urgency accept",
        "description": "test: why it runs here",
    }
    script = [opened_auto(incident), [ToolCall("t", "Bash", call), ("ask", "Bash", call, "t")]]
    gateway, chat, *_ = make(state, script, log, [issue(priority="urgent")])
    await poll(gateway)
    session = only(gateway.sessions.values())
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "update it", "8.0"))
    await settle(40)
    ((_place, view, _posted),) = chat.approvals
    assert view.summary == call["command"]
    await gateway.on_click(Click(view.request_id, OWNER, "deny"))
    await settle(40)
    assert log["answers"][0].allow is False
    await gateway.shutdown()


async def test_an_incident_opened_after_the_turn_is_recorded_with_the_batch(state):
    log = {}
    script = [[Text("stopped")], opened_auto(write_incident(state, number=12))]
    gateway, *_ = make(state, script, log, [issue(priority="urgent")])
    await poll(gateway)
    session = only(gateway.sessions.values())
    assert kept(session)["closed"] and kept(session)["incident"] is None
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "open it", "8.0", thread=session.conv.thread))
    await settle(40)
    assert session.conv.incident and kept(session)["incident"] == session.conv.incident
    await gateway.shutdown()


async def test_the_right_to_update_survives_a_restart_and_ends_with_the_channel(state):
    incident = write_incident(state, number=12)
    gateway, *_ = make(state, [opened_auto(incident)], {}, [issue(priority="urgent")])
    await poll(gateway)
    await gateway.shutdown()
    second, _chat, desk, _clock, tracker, _records = make(state, [], {}, [])
    second.load()
    await settle(40)
    session = only(second.sessions.values())
    assert kept(session)["closed"] and not desk.running
    second.prune_questions()
    assert kept(session)["closed"], "still open"
    tracker.closed.add(incident["id"])
    await second.incidents.archive_closed()
    second.prune_questions()
    assert st.read_batch(session.conv.triage_token) is None
    await second.shutdown()


async def test_a_turn_cut_off_after_its_incident_opened_is_closed_at_restart(state):
    incident = write_incident(state, number=12)
    gate = asyncio.Event()
    gateway, *_ = make(state, [[*opened_auto(incident), ("wait", gate)]], {}, [issue(priority="urgent")])
    await poll(gateway)
    session = only(gateway.sessions.values())
    assert session.conv.incident and not kept(session)["closed"]
    await gateway.shutdown()
    second, *_ = make(state, [], {}, [])
    second.load()
    assert kept(only(second.sessions.values()))["closed"]
    await second.shutdown()


async def test_a_batch_with_no_incident_is_removed_after_ninety_days(state):
    gateway, _chat, _desk, clock, *_ = make(state, [[Text("stopped")]], {}, [issue(priority="urgent")])
    await poll(gateway)
    session = only(gateway.sessions.values())
    session.conv.last_active = clock.now
    clock.now += 89 * 86400
    gateway.prune_questions()
    assert kept(session)["closed"]
    clock.now += 2 * 86400
    gateway.prune_questions()
    assert st.read_batch(session.conv.triage_token) is None
    await gateway.shutdown()


async def test_pruning_leaves_a_running_batch_alone(state):
    log, gate = {}, asyncio.Event()
    gateway, *_ = make(state, [[("wait", gate)]], log, [issue()])
    await poll(gateway)
    gateway.prune_questions()
    assert st.read_batch(log["security"][0]) is not None
    gate.set()
    await settle(40)
    await gateway.shutdown()


async def test_a_second_batch_for_the_project_joins_as_comments_only(state):
    incident = write_incident(state, number=12)
    log = {}
    gateway, chat, desk, *_ = make(state, [opened_auto(incident), []], log, [issue(priority="urgent")])
    await poll(gateway)
    desk.feed.found = [issue(5, priority="urgent")]
    await poll(gateway)
    assert log["policies"] == ["triage-only", "quiet"]
    assert len(gateway.sessions) == 1
    channel = next(iter(gateway.sessions.values())).conv.channel
    assert any(place.channel == channel and "triage of host-a" in text for place, text in chat.posts)
    await gateway.shutdown()


async def test_ending_without_an_incident_is_announced_and_not_left_open(state):
    gateway, chat, *_ = make(state, [[Text("stopped")]], {}, [issue(priority="urgent")])
    await poll(gateway)
    session = only(gateway.sessions.values())
    assert session.conv.ended
    assert any("without opening its incident" in text for text in chat.texts())
    await gateway.shutdown()


# --- nothing reaches a public record from the gateway's own process -----------------------


async def test_messages_and_images_are_not_copied_to_a_public_record(state):
    incident = write_incident(state, number=12)
    gateway, chat, _desk, _clock, tracker, _records = make(
        state, [opened_auto(incident), []], {}, [issue(priority="urgent")]
    )
    await poll(gateway)
    session = only(gateway.sessions.values())
    tracker.public.add(incident["id"])
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "the file is /srv/x", "8.0"))
    await settle(40)
    assert tracker.comments == []
    assert any("could not be copied" in text for text in chat.texts())
    with pytest.raises(PublicRecord):
        await gateway.private_records.tracker_for(session).comment(incident["id"], "image")
    await gateway.shutdown()


async def test_a_shared_image_is_not_described_on_a_public_record(state):
    incident = write_incident(state, number=12)
    script = [opened_auto(incident), share_events(spool(state))]
    gateway, chat, _desk, _clock, tracker, _records = make(state, script, {}, [issue(priority="urgent")])
    await poll(gateway)
    session = only(gateway.sessions.values())
    tracker.public.add(incident["id"])
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "show me the load", "8.0"))
    await settle(60)
    assert len(chat.uploads) == 1, "it is still posted in the private channel"
    assert tracker.comments == []
    assert "PublicRecord" in session.last_problem
    await gateway.shutdown()


async def test_a_private_record_still_gets_the_messages(state):
    incident = write_incident(state, number=12)
    gateway, _chat, _desk, _clock, tracker, _records = make(
        state, [opened_auto(incident), []], {}, [issue(priority="urgent")]
    )
    await poll(gateway)
    session = only(gateway.sessions.values())
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "looking", "8.0"))
    await settle(40)
    assert len(tracker.comments) == 1
    await gateway.shutdown()


async def test_a_security_conversation_does_not_follow_a_public_record(state):
    private, public = write_incident(state, number=12), write_incident(state, number=13)
    gateway, chat, _desk, _clock, tracker, _records = make(
        state, [opened_auto(private), opened_auto(public)], {}, [issue(priority="urgent")]
    )
    tracker.public.add(public["id"])
    await poll(gateway)
    session = only(gateway.sessions.values())
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "go on", "8.0"))
    await settle(40)
    assert session.conv.incident == private["id"]
    assert any("does not follow" in text for text in chat.texts())
    await gateway.shutdown()


async def test_an_outage_still_uses_the_public_tracker(state):
    incident = write_incident(state, number=12)
    gateway, _chat, _desk, _clock, tracker, _records = make(state, [opened_auto(incident), []], {}, [])
    tracker.public.add(incident["id"])
    await start_incident(gateway)
    session = only(gateway.sessions.values())
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "hello", "8.0"))
    await settle(40)
    assert len(tracker.comments) == 1
    await gateway.shutdown()


# --- staying out of outage work --------------------------------------------------------


def outage_runner(state, problems):
    settings = RunnerSettings(True, [1], 60, 1, 30, 0)
    return Runner(settings, AlertFeed(problems), RunnerState(state / "gateway" / "runner.json"), clock=lambda: NOW)


async def test_outage_alerts_are_never_relayed_into_a_security_incident(state):
    incident = write_incident(state, number=12)
    log = {}
    runner = outage_runner(state, [])
    gateway, *_ = make(
        state, [opened_auto(incident), []], log, [issue(priority="urgent")], runner=runner, max_sessions=3
    )
    await poll(gateway)
    runner.feed.result = [alert(since=NOW - 600)]
    await gateway.alert_triage.poll_once()
    await settle(40)
    assert len(gateway.sessions) == 2 and log["messages"][1].startswith("[alert]")
    assert log["private"] == [True, False]
    origins = sorted(s.conv.origin for s in gateway.sessions.values())
    assert origins == ["outage", SECURITY]
    await gateway.shutdown()


async def test_nothing_starts_while_an_outage_is_open(state):
    log = {}
    gateway, _chat, desk, *_ = make(state, [[]], log, [issue()], max_sessions=5)
    await start_incident(gateway)
    await poll(gateway)
    assert log["policies"] == ["chat"] and desk.state.count == 0
    await gateway.shutdown()


async def test_a_slot_must_be_left_free(state):
    log = {}
    gateway, *_ = make(state, [[]], log, [issue()], max_sessions=1)
    await poll(gateway)
    assert "policies" not in log
    await gateway.shutdown()


async def test_one_at_a_time(state):
    log, gate = {}, asyncio.Event()
    gateway, *_ = make(state, [[("wait", gate)], []], log, [issue(1), issue(2, "host-b")], max_sessions=5)
    await poll(gateway)
    await poll(gateway)
    assert log["policies"] == ["quiet"]
    gate.set()
    await settle(40)
    await gateway.shutdown()


async def test_an_outage_takes_the_other_slot_while_a_quiet_triage_runs(state):
    log, gate = {}, asyncio.Event()
    gateway, *_ = make(state, [[("wait", gate)], [Text("on it")]], log, [issue()])
    await poll(gateway)
    await start_incident(gateway)
    assert log["policies"] == ["quiet", "chat"]
    gate.set()
    await settle(40)
    await gateway.shutdown()


async def test_an_idle_security_incident_gives_its_slot_to_an_outage(state):
    incident = write_incident(state, number=12)
    log = {}
    gateway, chat, *_ = make(state, [opened_auto(incident), [], [], []], log, [issue(priority="urgent")])
    await poll(gateway)
    session = only(gateway.sessions.values())
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "looking", "8.0"))
    await settle(40)
    assert session.driver is not None
    await start_incident(gateway, "one")
    await start_incident(gateway, "two")
    await settle(40)
    assert session.driver is None and any("stopped to free a session" in text for text in chat.texts())
    await gateway.shutdown()


# --- pacing and memory --------------------------------------------------------------------


async def test_the_daily_cap_resets_at_local_midnight_and_is_announced_once(state):
    log = {}
    config = {"daily_sessions": 1, "cooldown_minutes": 0}
    gateway, chat, desk, clock, *_ = make(state, [], log, [issue(1, priority="high")], config=config)
    await poll(gateway)
    desk.feed.found = [issue(2, "host-b", priority="urgent")]
    await poll(gateway)
    await poll(gateway)
    assert len(log["policies"]) == 1
    assert sum("wait for tomorrow" in text for text in chat.texts()) == 1
    clock.now += 3600  # 00:30 the next day in Brisbane, still 1 December in UTC
    await poll(gateway)
    assert len(log["policies"]) == 2 and desk.state.day == "2026-12-02"
    await gateway.shutdown()


async def test_attempts_are_counted_before_the_session_and_survive_a_restart(state):
    config = {"cooldown_minutes": 0}
    gateway, chat, desk, *_ = make(state, [], {}, [issue()], config=config)
    for _ in range(4):
        await poll(gateway)
    assert desk.state.attempts == {"example/tracker#1": 3}
    assert sum("gave up after 3 sessions" in text for text in chat.texts()) == 1
    again = SecurityState.load(desk.state.path)
    assert again.attempts == desk.state.attempts and again.gave_up == ["example/tracker#1"] and again.count == 3
    await gateway.shutdown()


async def test_a_triaged_issue_is_forgotten_so_a_deleted_comment_starts_afresh(state):
    config = {"cooldown_minutes": 0}
    gateway, _chat, desk, *_ = make(state, [], {}, [issue()], config=config)
    await poll(gateway)
    desk.feed.found = [issue(triaged=True)]
    await poll(gateway)
    assert desk.state.attempts == {}
    await gateway.shutdown()


async def test_a_source_that_cannot_be_read_is_announced_once_and_recovers(state):
    gateway, chat, desk, *_ = make(state, [], {}, [])
    desk.feed.fail = True
    await poll(gateway)
    await poll(gateway)
    desk.feed.fail = False
    await poll(gateway)
    assert [t for t in chat.texts() if "security source" in t] == [
        "The security source could not be read (SiteError).",
        "The security source is readable again.",
    ]
    await gateway.shutdown()


async def test_a_restart_mid_triage_tells_the_agent_again_and_ends_other_batches(state):
    log, gate = {}, asyncio.Event()
    gateway, *_ = make(state, [[("wait", gate)]], log, [issue(priority="urgent")])
    await poll(gateway)
    session = only(gateway.sessions.values())
    token = session.conv.triage_token
    stray = st.Batch("host-z", "quiet", [issue(9, "host-z")], token="ef" * 16)
    st.write_batch(stray)
    await gateway.shutdown()
    again: dict = {}
    second, *_ = make(state, [[]], again, [])
    second.load()
    await settle(40)
    assert again["messages"] == [prompts.security_message(st.Batch("host-a", "urgent", [issue(priority="urgent")]))]
    assert again["security"] == [token]
    assert st.read_batch("ef" * 16) is None
    await second.shutdown()


async def test_a_record_opened_before_records_said_so_is_marked_at_load(state):
    incident = {**write_incident(state, number=12), "auto": True}
    path = state / "xdg" / "sre-harness" / "incidents" / f"{incident['id']}.json"
    path.write_text(json.dumps(incident))
    gateway, *_ = make(state, [opened_auto(incident)], {}, [issue(priority="urgent")])
    await poll(gateway)
    await gateway.shutdown()
    second, *_ = make(state, [], {}, [])
    second.load()
    assert json.loads(path.read_text())["security"] is True
    await second.shutdown()


def test_a_conversation_saved_before_this_version_is_outage_work(tmp_path):
    path = tmp_path / "conversations.json"
    path.write_text(json.dumps({"v": 1, "conversations": [{"key": "C:1", "channel": "C"}]}))
    (conv,) = Store(path).load()
    assert conv.origin == "outage" and conv.project == ""


# --- a triage that died before its record ---------------------------------------------------


async def dead_triage(state, log, **overrides):
    """An unattended outage triage whose agent stopped on an error before opening anything."""
    runner = outage_runner(state, [alert(since=NOW - 600)])
    script = [[TurnEnd("s", "API error 429")], [Text("again")], [], []]
    gateway, chat, desk, *_ = make(state, script, log, [issue()], runner=runner, max_sessions=3, **overrides)
    await gateway.alert_triage.poll_once()
    await settle(40)
    return gateway, chat, desk, only(gateway.sessions.values())


async def test_a_triage_with_no_record_stops_counting_after_an_hour(state):
    log = {}
    gateway, chat, desk, session = await dead_triage(state, log)
    await poll(gateway)
    assert log["policies"] == ["triage-only"], "held back while it may still recover"
    session.conv.last_active -= STALLED_MINUTES * 60
    await poll(gateway)
    assert session.conv.ended and log["policies"] == ["triage-only", "quiet"]
    await poll(gateway)
    assert sum("opened no record" in text for text in chat.texts()) == 1
    assert desk.state.count == 1
    await gateway.shutdown()


async def test_a_new_alert_then_starts_a_triage_of_its_own(state):
    log = {}
    gateway, _chat, _desk, session = await dead_triage(state, log)
    session.conv.last_active -= STALLED_MINUTES * 60
    gateway.runner.feed.result = [alert("Disk", since=NOW - 300)]
    gateway.runner.state.cooldowns.clear()
    await gateway.alert_triage.poll_once()
    await settle(40)
    assert log["policies"] == ["triage-only", "triage-only"] and len(gateway.sessions) == 2
    await gateway.shutdown()


async def test_the_clock_survives_a_restart(state):
    gateway, _chat, _desk, session = await dead_triage(state, {})
    session.conv.last_active -= STALLED_MINUTES * 60
    await gateway.shutdown()
    second, chat, *_ = make(state, [], {}, [])
    second.load()
    await second.stalled.expire()
    assert any("opened no record" in text for text in chat.texts())
    await second.shutdown()


async def test_a_message_resumes_it(state):
    log = {}
    gateway, _chat, _desk, session = await dead_triage(state, log)
    session.conv.last_active -= STALLED_MINUTES * 60
    await poll(gateway)
    await gateway.on_message(Incoming(HUB, OWNER, "carry on", "9.0", thread=session.conv.thread))
    await settle(40)
    assert "chat" in log["policies"]
    await gateway.shutdown()


@pytest.mark.parametrize("change", ["incident", "person", "responder", "running"])
async def test_only_an_unworked_unattended_triage_expires(state, change):
    gateway, chat, _desk, session = await dead_triage(state, {})
    session.conv.last_active -= STALLED_MINUTES * 60
    if change == "incident":
        session.conv.incident = "catalog-12"
    elif change == "person":
        session.conv.auto = False
    elif change == "responder":
        session.conv.policy = "chat"
    else:
        session.busy = True
    await gateway.stalled.expire()
    assert not session.conv.ended and not any("opened no record" in text for text in chat.texts())
    session.busy = False
    await gateway.shutdown()


async def test_a_refused_drill_names_what_is_in_the_way(state):
    log = {}
    gateway, chat, desk, session = await dead_triage(state, log)
    desk.feed.drills["example/site#3"] = issue(3)
    command = Command("incident", OWNER, HUB, "drill security example/site#3")
    await gateway.on_command(command)
    assert "an outage is being worked: a conversation with no record yet" in chat.told[-1][1]
    assert session.conv.thread in chat.told[-1][1]
    session.conv.ended = True
    desk.running.add("x")
    await gateway.on_command(command)
    assert "another security triage is running" in chat.told[-1][1]
    desk.running.clear()
    await gateway.shutdown()


async def test_a_drill_with_no_slot_left_says_so(state):
    gateway, chat, desk, *_ = make(state, [], {}, [], max_sessions=1)
    desk.feed.drills["example/site#3"] = issue(3)
    await gateway.on_command(Command("incident", OWNER, HUB, "drill security example/site#3"))
    assert "no agent session would be left free (0 of 1 in use)" in chat.told[-1][1]
    await gateway.shutdown()


# --- drills -----------------------------------------------------------------------------------


async def test_a_drill_runs_one_issue_and_records_no_state(state):
    log = {}
    gateway, chat, desk, *_ = make(state, [[]], log, [])
    desk.feed.drills["example/site#3"] = issue(3)
    await gateway.on_command(Command("incident", OWNER, HUB, "drill security example/site#3"))
    await settle(40)
    assert log["policies"] == ["quiet"] and "Drill: security triage" in chat.texts()[-1]
    assert desk.state.count == 0 and not desk.state.attempts and not desk.state.cooldowns
    await gateway.shutdown()


async def test_an_urgent_drill_opens_as_a_drill(state):
    log = {}
    gateway, _chat, desk, *_ = make(state, [[]], log, [])
    desk.feed.drills["example/site#3"] = issue(3, priority="urgent")
    await gateway.on_command(Command("incident", OWNER, HUB, "drill security example/site#3"))
    await settle(40)
    assert "--auto --drill" in log["messages"][0]
    assert next(iter(gateway.sessions.values())).conv.drill
    await gateway.shutdown()


async def test_a_drill_on_anything_else_is_refused(state):
    gateway, chat, *_ = make(state, [], {}, [])
    await gateway.on_command(Command("incident", OWNER, HUB, "drill security example/site#9"))
    assert chat.told == [(OWNER, "example/site#9 is not a drill issue")] and gateway.sessions == {}


async def test_a_site_without_the_section_says_so(state):
    gateway, chat, *_ = make_gateway(state, [], {})
    await gateway.on_command(Command("incident", OWNER, HUB, "drill security example/site#9"))
    assert "no security triage" in chat.told[0][1]


def test_a_record_is_private_only_when_the_site_says_so():
    doc = {
        "repos": {"cat": {"repo": "o/c", "visibility": "private"}, "my-inc": {"repo": "o/i", "visibility": "public"}}
    }
    tracker = GhTracker(doc)
    assert tracker.is_private("cat-3")
    assert not tracker.is_private("my-inc-3") and not tracker.is_private("other-3") and not tracker.is_private("")


# --- instructions -------------------------------------------------------------------------------


def test_the_instructions_fit_the_mode():
    quiet = prompts.system_append("/s", security=True)
    urgent = prompts.system_append("/s", triage=True, security=True)
    assert "/s/security_triage.py context" in quiet and "Open no incident record" in quiet
    assert "Submit every issue FIRST" in urgent and "UNATTENDED TRIAGE" in urgent
    assert "security_triage" not in prompts.system_append("/s", triage=True)
    joined = prompts.system_append("/s", joined=True)
    assert "/s/security_triage.py update" in joined and "UNATTENDED TRIAGE" not in joined
    assert "security_triage" not in prompts.system_append("/s")
    assert "/site, /plugin" in prompts.system_append("/s", security=True, readable="/site, /plugin")


# --- an open outage holds security back only while it is worked (homelabia#444) --------


def go_quiet(gateway, minutes):
    """The outage conversation has done nothing for this long."""
    for session in gateway.sessions.values():
        session.conv.last_active = time.time() - minutes * 60


async def test_a_quiet_outage_no_longer_holds_security_back(state):
    log = {}
    gateway, _chat, desk, *_ = make(state, [[], []], log, [issue()], max_sessions=5)
    await start_incident(gateway)
    await settle(40)
    go_quiet(gateway, 31)
    await poll(gateway)
    assert desk.state.count == 1 and "quiet" in log["policies"]
    await gateway.shutdown()


async def test_a_recently_active_outage_still_holds(state):
    log = {}
    gateway, _chat, desk, *_ = make(state, [[]], log, [issue()], max_sessions=5)
    await start_incident(gateway)
    await settle(40)
    go_quiet(gateway, 29)
    await poll(gateway)
    assert desk.state.count == 0 and desk.held.since is not None
    await gateway.shutdown()


@pytest.mark.parametrize("work", ["busy", "queued"])
async def test_an_outage_being_worked_holds_however_old(state, work):
    log = {}
    gateway, _chat, desk, *_ = make(state, [[]], log, [issue()], max_sessions=5)
    await start_incident(gateway)
    await settle(40)
    go_quiet(gateway, 600)
    session = only(gateway.sessions.values())
    if work == "busy":
        session.busy = True
    else:
        session.worker.cancel()
        session.queue.put_nowait("more")
    await poll(gateway)
    assert desk.state.count == 0
    session.busy = False
    await gateway.shutdown()


async def test_the_quiet_time_is_the_sites(state):
    log = {}
    gateway, _chat, desk, *_ = make(state, [[]], log, [issue()], max_sessions=5, config={"outage_quiet_minutes": 120})
    await start_incident(gateway)
    await settle(40)
    go_quiet(gateway, 60)
    await poll(gateway)
    assert desk.state.count == 0
    await gateway.shutdown()


async def test_a_long_hold_is_told_once_and_armed_again_by_a_start(state):
    log = {}
    gateway, chat, desk, clock, *_ = make(state, [[], [], []], log, [issue()], max_sessions=5)
    await start_incident(gateway)
    await settle(40)
    await poll(gateway)

    def held():
        return [text for text in chat.texts() if "held back for 6 hours" in text]

    assert not held()
    clock.now += HOLD_NOTICE_SECONDS
    go_quiet(gateway, 0)
    await poll(gateway)
    await poll(gateway)
    assert len(held()) == 1 and "an outage is being worked" in held()[0]
    go_quiet(gateway, 31)
    await poll(gateway)
    assert desk.state.count == 1 and desk.held.since is None and not desk.held.told
    await gateway.shutdown()


async def test_status_says_what_holds_it(state):
    log = {}
    gateway, _chat, _desk, clock, *_ = make(state, [[]], log, [issue()], max_sessions=5)
    await start_incident(gateway)
    await settle(40)
    await poll(gateway)
    clock.now += 3600
    facts = gateway.status.security_facts()
    assert "an outage is being worked" in facts.held and "(for 1h 0m)" in facts.held
    await gateway.shutdown()


async def test_status_names_the_model_of_a_quiet_triage(state):
    gate = asyncio.Event()
    models = ModelChoice("opencode-go", "a")
    gateway, _chat, _desk, *_ = make(state, [[("wait", gate)]], {}, [issue()], models=models)
    await poll(gateway)
    (line,) = gateway.status._quiet_lines()  # pylint: disable=protected-access
    assert line.what.startswith("security triage of ") and line.model == "opencode-go/a"
    gate.set()
    await settle(40)
    await gateway.shutdown()


async def test_a_shared_status_does_not_name_a_stopped_security_triage(state):
    models = ModelChoice("opencode-go", "a", ("a", "b"))
    incident = write_incident(state, number=12)
    script = [opened_auto(incident)]
    gateway, chat, _desk, *_ = make(state, script, {}, [issue(1, priority="urgent")], models=models)
    await poll(gateway)
    session = only(gateway.sessions.values())
    assert session.conv.origin == SECURITY and session.conv.project and session.conv.incident
    session.conv.model, session.conv.model_agent = "b", gateway.agents.main
    await gateway.chosen_models.park(session)
    chat.posts.clear()
    await gateway.on_command(Command("sre", OWNER, HUB, "status share"))
    shared = "\n".join(text for _place, text in chat.posts)
    assert "- 1 conversation not named in a shared status" in shared
    assert session.conv.incident not in shared and session.conv.project not in shared
    await gateway.shutdown()


# --- a session that never read its batch gives it back (homelabia#473) ----------------

LIMIT = "API error 429, api_error"


def reads(error=None):
    """A session that called a tool, as the agent does first, and then ended."""
    return [ToolCall("t", "Bash", {"command": "echo"}), TurnEnd("s", error)]


def started(log):
    return len(log.get("policies", []))


async def test_an_error_before_any_tool_call_gives_the_attempt_back_and_pauses(state):
    log = {}
    gateway, chat, desk, clock, *_ = make(state, [[TurnEnd("s", LIMIT)]], log, [issue()])
    await poll(gateway)
    assert desk.state.attempts == {} and desk.state.last_attempt == {}
    assert desk.state.count == 0 and desk.state.cooldowns == {}
    assert desk.paused_until == clock.now + 3600 and desk.pause_strikes == 1
    assert any("Security triage paused until" in text and LIMIT in text for text in chat.texts())
    await poll(gateway)  # paused: nothing starts
    assert started(log) == 1
    await gateway.shutdown()


async def test_the_pause_doubles_to_four_hours_and_a_read_ends_it(state):
    log = {}
    script = [[TurnEnd("s", LIMIT)] for _ in range(4)] + [reads()]
    gateway, _chat, desk, clock, *_ = make(state, script, log, [issue()])
    for wait in (3600, 7200, 14400, 14400):
        await poll(gateway)
        assert desk.paused_until == clock.now + wait
        clock.now += wait + 1
    await poll(gateway)
    assert started(log) == 5 and desk.paused_until is None and desk.pause_strikes == 0
    await gateway.shutdown()


async def test_an_error_after_a_tool_call_still_counts_and_three_give_up(state):
    log = {}
    script = [reads("boom") for _ in range(3)]
    gateway, chat, desk, *_ = make(state, script, log, [issue()], config={"cooldown_minutes": 0})
    for _ in range(4):
        await poll(gateway)
    assert desk.state.attempts == {"example/tracker#1": 3} and desk.paused_until is None
    assert sum("gave up after 3 sessions" in text for text in chat.texts()) == 1
    await gateway.shutdown()


async def test_a_session_that_ends_without_an_error_counts(state):
    gateway, _chat, desk, *_ = make(state, [[]], {}, [issue()])
    await poll(gateway)
    assert desk.state.attempts == {"example/tracker#1": 1} and desk.paused_until is None
    await gateway.shutdown()


async def test_an_urgent_triage_that_never_read_its_batch_gives_it_back(state):
    log = {}
    gateway, chat, desk, clock, *_ = make(state, [[TurnEnd("s", LIMIT)]], log, [issue(priority="urgent")])
    await poll(gateway)
    assert desk.state.attempts == {} and desk.state.count == 0
    assert desk.paused_until == clock.now + 3600
    assert any("Security triage paused until" in text for text in chat.texts())
    await gateway.shutdown()


@pytest.mark.parametrize("age", [None, 8 * 86400, 6 * 86400])
async def test_a_given_up_issue_is_tried_again_after_a_week(state, age):
    log = {}
    gateway, _chat, desk, clock, *_ = make(state, [[]], log, [issue()], config={"cooldown_minutes": 0})
    ref = "example/tracker#1"
    desk.state.attempts, desk.state.gave_up = {ref: 3}, [ref]
    if age is not None:
        desk.state.last_attempt = {ref: clock.now - age}
    await poll(gateway)
    if age == 6 * 86400:
        assert started(log) == 0 and desk.state.attempts == {ref: 3} and desk.state.gave_up == [ref]
    else:  # a week old, or with no time kept (state written before 0.34.0)
        assert started(log) == 1 and desk.state.attempts == {ref: 1} and desk.state.gave_up == []
    await gateway.shutdown()


def test_state_written_before_the_last_attempt_was_kept_still_loads(tmp_path):
    path = tmp_path / "security.json"
    path.write_text(json.dumps({"v": 1, "attempts": {"a#1": 3}, "gave_up": ["a#1"], "day": "", "count": 0}))
    state = SecurityState.load(path)
    assert state.attempts == {"a#1": 3} and state.last_attempt == {}
    state.last_attempt["a#1"] = 5.0
    state.save()
    assert SecurityState.load(path).last_attempt == {"a#1": 5.0}


async def test_status_says_when_security_triage_is_paused(state):
    gateway, _chat, desk, clock, *_ = make(state, [[TurnEnd("s", LIMIT)]], {}, [issue()])
    await poll(gateway)
    facts = gateway.status.security_facts()
    assert facts.paused == desk.paused_text() and facts.paused is not None
    assert "paused until" in facts.block
    clock.now += 3601
    assert gateway.status.security_facts().paused is None
    await gateway.shutdown()


async def test_a_failing_drill_does_not_pause_security_triage(state):
    log = {"fail_starts": 1}
    gateway, _chat, desk, *_ = make(state, [], log, [])
    desk.feed.drills["example/site#3"] = issue(3)
    await gateway.on_command(Command("incident", OWNER, HUB, "drill security example/site#3"))
    await settle(40)
    assert desk.paused_until is None and desk.pause_strikes == 0 and desk.state.attempts == {}
    await gateway.shutdown()
