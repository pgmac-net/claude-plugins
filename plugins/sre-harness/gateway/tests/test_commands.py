"""'/sre status', '/sre release' and 'help': answered by the gateway itself, with no agent (homelabia#397)."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime

import pytest

from fakes import settle
from sre_gateway import commands, harness
from sre_gateway.agent import Notice, Text, TurnEnd
from sre_gateway.chat import Command, Incoming
from sre_gateway.security import SECURITY
from test_gateway import HUB, OWNER, STRANGER, TOKEN, open_events, write_incident  # pylint: disable=wrong-import-order
from test_gateway import make as make_gateway  # pylint: disable=wrong-import-order
from test_runner import FakeFeed, alert  # pylint: disable=wrong-import-order
from test_runner import make as make_runner  # pylint: disable=wrong-import-order
from test_security import issue as finding  # pylint: disable=wrong-import-order
from test_security import make as make_security  # pylint: disable=wrong-import-order

ELSEWHERE = "C" + "0ELSEWHE1"
Record = harness.incident_summary.Record
Summary = harness.incident_summary.Summary


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


class Asker:
    """Runs slash commands and keeps what each one answered, as the platform's response does."""

    def __init__(self, gateway, user=OWNER):
        self.gateway = gateway
        self.user = user
        self.said: list[str] = []

    async def __call__(self, name, text):
        async def answer(reply):
            self.said.append(reply)

        before = len(self.said)
        await self.gateway.on_command(Command(name, self.user, ELSEWHERE, text, answer=answer))
        await settle()
        return "\n".join(self.said[before:])


async def started(state, script, *texts, **kwargs):
    """A gateway with one conversation per text, and something to ask it with."""
    log: dict = {}
    gateway, chat, tracker, _records = make_gateway(state, script, log, **kwargs)
    for number, text in enumerate(texts):
        await gateway.on_message(Incoming(HUB, OWNER, text, f"{number}.5", mentions_bot=True))
        await settle()
    return gateway, chat, tracker, log, Asker(gateway)


def live(gateway) -> int:
    return gateway.slots.live


# --- which commands the gateway answers itself ----------------------------------------------


@pytest.mark.parametrize(("name", "text"), [("sre", "status"), ("sre", " STATUS "), ("incident", "Status")])
async def test_status_starts_no_agent_and_no_conversation(state, name, text):
    gateway, chat, _t, log, ask = await started(state, [])
    assert "agents in use" in await ask(name, text)
    assert log == {} and gateway.sessions == {} and chat.posts == []
    await gateway.shutdown()


@pytest.mark.parametrize("text", ["status of ingress?", "help me find the slow disk", "release the hounds now"])
async def test_anything_longer_is_still_a_question(state, text):
    gateway, _c, _t, log, ask = await started(state, [[Text("ok")]])
    await ask("sre", text)
    assert text in log["messages"][0]
    await gateway.shutdown()


@pytest.mark.parametrize("text", ["status page is down", "help desk is down", "release pipeline is failing"])
async def test_anything_longer_still_starts_an_incident(state, text):
    gateway, _c, _t, log, ask = await started(state, [[]])
    await ask("incident", text)
    assert f"started an incident: {text}" in log["messages"][0]
    await gateway.shutdown()


async def test_only_a_responder_sees_status_or_releases(state):
    gateway, chat, _t, _log, _ask = await started(state, [])
    ask = Asker(gateway, STRANGER)
    for text in ("status", "status share", "release incidents-7"):
        said = await ask("sre", text)
        assert "Only listed responders" in said and "agents in use" not in said
    for text in ("status", "release", "release incidents-7"):
        assert "Only listed responders" in await ask("incident", text)
    assert chat.posts == []
    await gateway.shutdown()


async def test_an_answer_the_platform_refuses_is_told_in_the_channel(state):
    gateway, chat, _t, _log, _ask = await started(state, [])

    async def refuse(_reply):
        raise RuntimeError("expired")

    await gateway.on_command(Command("sre", OWNER, ELSEWHERE, "status", answer=refuse))
    assert chat.told[0][0] == OWNER and "agents in use" in chat.told[0][1]
    await gateway.shutdown()


async def test_share_posts_the_status_to_the_hub(state):
    gateway, chat, _t, _log, ask = await started(state, [])
    for name in ("sre", "incident"):
        chat.posts.clear()
        assert "Shared" in await ask(name, "status share")
        place, text = chat.posts[0]
        assert place.channel == HUB and f"name-{OWNER}" in text and "agents in use" in text
    await gateway.shutdown()


async def test_a_status_is_scrubbed(state):
    gateway, chat, tracker, _log, ask = await started(state, [])
    tracker.records = Summary([incident_record(title=f"leak {TOKEN}")])
    assert TOKEN not in await ask("sre", "status")
    await ask("sre", "status share")
    assert chat.posts and all(TOKEN not in text for text in chat.texts())
    await gateway.shutdown()


# --- help ------------------------------------------------------------------------------------


@pytest.mark.parametrize("text", ["help", "Help ", ""])
async def test_help_is_for_anyone_and_starts_nothing(state, text):
    gateway, chat, _t, log, _ask = await started(state, [])
    ask = Asker(gateway, STRANGER)
    sre = await ask("sre", text)
    for usage in (
        "`/sre <question>`",
        "`/sre status`",
        "`/sre status share`",
        "`/sre release <id>`",
        "`/incident help`",
    ):
        assert usage in sre
    assert "10 turns" in sre and "10 minutes" in sre
    inc = await ask("incident", text)
    for usage in (
        "`/incident <what is broken>`",
        "`/incident drill <text>`",
        "`/incident status`",
        "`/incident release <id>`",
        "`/sre help`",
    ):
        assert usage in inc
    assert log == {} and gateway.sessions == {} and chat.posts == []
    await gateway.shutdown()


async def test_help_lists_a_source_drill_only_when_the_site_has_that_source(state):
    gateway, _c, _t, _log, ask = await started(state, [])
    said = await ask("incident", "help")
    assert "drill alert" not in said and "drill security" not in said
    await gateway.shutdown()
    gateway, _chat, _records, _policies = make_runner(state, [], {}, FakeFeed())
    assert "`/incident drill alert <host>[/check] <text>`" in await Asker(gateway)("incident", "help")


# --- what status gathers ------------------------------------------------------------------------


def incident_record(**extra):
    values = {
        "id": "incidents-7",
        "kind": "incident",
        "state": "active",
        "title": "Web down",
        "url": "https://github.com/example-org/incidents/issues/7",
        "phase": "Diagnosing",
        "severity": "P2",
        "started": datetime.now(UTC),
        **extra,
    }
    return Record(**values)


async def test_status_reads_the_alert_source_live_and_says_how_triage_stands(state):
    feed = FakeFeed([alert(), alert("Disk", host="lab01")])
    gateway, _chat, _records, _policies = make_runner(state, [], {}, feed)
    said = await Asker(gateway)("sre", "status")
    assert "2 unhandled (2 CRITICAL)" in said and "`web01/HTTP` CRITICAL" in said
    assert "Triage: 1 next to be triaged, 1 not on a triaged service" in said


async def test_status_does_not_count_as_a_poll(state):
    gateway, _chat, _records, _policies = make_runner(state, [], {}, FakeFeed([alert()]))
    await Asker(gateway)("sre", "status")
    assert gateway.sessions == {} and gateway.runner.state.seen == {}


async def test_one_unreadable_source_does_not_hide_the_others(state):
    feed = FakeFeed()
    feed.fail = True
    gateway, _chat, _records, _policies = make_runner(state, [], {}, feed)
    gateway.incidents.tracker.records = Summary([incident_record()])
    said = await Asker(gateway)("sre", "status")
    assert "could not be read (ConnectionError)" in said and "[incidents-7]" in said


async def test_a_slow_source_does_not_hold_up_the_status(state, monkeypatch):
    monkeypatch.setattr(commands, "READ_SECONDS", 0.05)
    gateway, _c, tracker, _log, ask = await started(state, [])

    async def never():
        await asyncio.sleep(60)

    tracker.summary = never
    began = time.monotonic()
    await gateway.on_command(Command("sre", OWNER, ELSEWHERE, "status", answer=_keep(ask.said)))
    assert time.monotonic() - began < 5
    assert "could not be read (TimeoutError)" in ask.said[-1]
    await gateway.shutdown()


def _keep(into):
    async def answer(reply):
        into.append(reply)

    return answer


async def test_an_unreadable_tracker_lists_the_gateways_own_conversations(state):
    record = write_incident(state)
    gateway, _c, tracker, _log, ask = await started(state, [open_events(record)], "Web down")
    tracker.fail = True
    said = await ask("sre", "status")
    assert "could not be read (RuntimeError)" in said and "incidents-7" in said
    await gateway.shutdown()


async def test_a_long_tracker_error_is_not_shown(state):
    gateway, _c, tracker, _log, ask = await started(state, [])

    async def broken():
        raise harness.sre_common.SiteError("gh said something about a private thing")

    tracker.summary = broken
    assert "private thing" not in await ask("sre", "status")
    await gateway.shutdown()


async def test_agents_are_listed_with_their_state_and_id(state):
    hold = asyncio.Event()
    gateway, _c, _t, _log, ask = await started(state, [[], [("wait", hold)]], "Web down", "DNS down")
    first, second = gateway.sessions.values()
    said = await ask("sre", "status")
    assert "2 of 2 in use, 0 free" in said
    assert f"`{first.sid}` incident (no record yet): idle for" in said
    assert f"`{second.sid}` incident (no record yet): working for" in said
    assert first.sid != second.sid
    assert "A question cannot start: no agent session would be left free" in said
    assert f"`/sre release {first.sid}`" in said
    assert "stops at" in said
    hold.set()
    await settle()
    await gateway.shutdown()


async def test_an_agent_waiting_for_an_approval_says_so(state):
    record = write_incident(state)
    script = [
        open_events(record) + [("ask", "Bash", {"command": "reboot", "description": "test: why it runs here"}, "t-1")]
    ]
    gateway, chat, _t, _log, ask = await started(state, script, "Web down")
    assert chat.approvals
    assert "`incidents-7` incident: waiting for approval for" in await ask("sre", "status")
    await gateway.shutdown()


async def test_work_waiting_for_a_slot_is_counted(state):
    hold = asyncio.Event()
    gateway, _c, _t, _log, ask = await started(state, [[("wait", hold)], []], "Web down", "DNS down", max_sessions=1)
    said = await ask("sre", "status")
    assert "1 of 1 in use, 0 free, 1 waiting for one" in said
    assert "waiting for a free agent" in said
    hold.set()
    await settle()
    await gateway.shutdown()


async def test_a_question_that_could_reclaim_an_ended_incident_can_start(state):
    gateway, _c, _t, _log, ask = await started(state, [[], []], "Web down", "DNS down")
    first, second = gateway.sessions.values()
    first.conv.ended = second.conv.ended = True
    said = await ask("sre", "status")
    assert "A question could start now." in said
    await gateway.shutdown()


async def test_security_triage_is_shown_with_its_obstacle(state):
    gateway, _chat, *_rest = make_security(state, [], {}, [finding()])
    said = await Asker(gateway)("sre", "status")
    assert "### Security triage" in said and "A security triage could start now." in said
    gateway.security.running.add("f" * 32)
    said = await Asker(gateway)("sre", "status")
    assert "A security triage cannot start: another security triage is running." in said


async def test_health_tells_the_last_good_turn_and_the_last_error(state):
    script = [[], [Notice("usage limit reached " + TOKEN), TurnEnd("s", "usage limit " + TOKEN)]]
    gateway, _c, _t, _log, ask = await started(state, script, "Web down")
    assert gateway.vitals.last_ok is not None and gateway.vitals.last_error is None
    await gateway.on_message(Incoming(HUB, OWNER, "more", "9.0", thread="0.5"))
    await settle()
    said = await ask("sre", "status")
    # Scrubbed when kept, not only when said: a cut-off secret would no longer be recognised.
    assert TOKEN not in gateway.vitals.last_error[1]
    assert "Last agent error: 20" in said and "usage limit" in said and TOKEN not in said
    assert "Last agent turn that finished: 20" in said
    await gateway.shutdown()


async def test_a_turn_that_failed_is_not_a_finished_one(state):
    gateway, _c, _t, _log, ask = await started(state, [[Notice("overloaded")]], "Web down")
    assert "Last agent turn that finished: none since restart" in await ask("sre", "status")
    await gateway.shutdown()


async def test_an_agent_that_does_not_start_is_the_last_error(state, monkeypatch):
    monkeypatch.setattr("sre_gateway.gateway.START_RETRY_SECONDS", 0)
    gateway, _c, _t, log, ask = await started(state, [])
    log["fail_starts"] = 3
    await gateway.on_message(Incoming(HUB, OWNER, "Web down", "5.0", mentions_bot=True))
    await settle(60)
    assert "did not start: RuntimeError" in await ask("sre", "status")
    await gateway.shutdown()


# --- release --------------------------------------------------------------------------------------


async def test_release_parks_an_idle_agent_and_the_next_message_resumes_it(state):
    record = write_incident(state)
    gateway, chat, _t, log, ask = await started(state, [open_events(record), [Text("back")]], "Web down")
    session = next(iter(gateway.sessions.values()))
    resumed = session.driver.session_id
    said = await ask("sre", "release INCIDENTS-7")
    assert "incidents-7" in said and session.driver is None and live(gateway) == 0
    assert any(f"name-{OWNER}" in text and "resumes it" in text for place, text in chat.posts if place == session.place)
    assert not session.conv.ended and not session.conv.archived
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "more", "9.0"))
    await settle()
    assert log["starts"][-1] == resumed and "back" in chat.texts()
    await gateway.shutdown()


async def test_release_ends_a_question(state):
    gateway, chat, _t, _log, ask = await started(state, [[Text("99%")]])
    await ask("sre", "how is ingress?")
    session = next(iter(gateway.sessions.values()))
    assert "released" in (await ask("sre", f"release {session.sid}")).lower()
    assert gateway.sessions == {} and live(gateway) == 0
    assert f"ended by name-{OWNER}" in chat.texts()[-1]
    await gateway.shutdown()


async def test_release_refuses_a_busy_agent(state):
    hold = asyncio.Event()
    gateway, _c, _t, _log, ask = await started(state, [[("wait", hold)]], "Web down")
    session = next(iter(gateway.sessions.values()))
    assert "is working" in await ask("sre", f"release {session.sid}")
    assert session.driver is not None
    hold.set()
    await settle()
    await gateway.shutdown()


async def test_release_refuses_an_agent_waiting_for_an_approval(state):
    record = write_incident(state)
    script = [
        open_events(record) + [("ask", "Bash", {"command": "reboot", "description": "test: why it runs here"}, "t-1")]
    ]
    gateway, chat, _t, _log, ask = await started(state, script, "Web down")
    assert "waiting for approval" in await ask("sre", "release incidents-7")
    assert chat.approvals and live(gateway) == 1
    await gateway.shutdown()


async def test_release_refuses_an_agent_that_is_starting_its_turn(state):
    gateway, _c, _t, _log, ask = await started(state, [[]], "Web down")
    session = next(iter(gateway.sessions.values()))
    # Between the agent starting and its turn beginning, busy is still False.
    session.indicator = object()
    assert "is starting" in await ask("sre", f"release {session.sid}")
    assert session.driver is not None
    session.indicator = None
    await gateway.shutdown()


async def test_release_refuses_while_a_message_is_queued(state):
    gateway, _c, _t, _log, _ask = await started(state, [[]], "Web down")
    session = next(iter(gateway.sessions.values()))
    session.queue.put_nowait("[chat] more")
    assert "message" in gateway.status.release_problem(session)
    await settle()
    await gateway.shutdown()


async def test_release_of_something_with_no_agent_says_so(state):
    gateway, _c, _t, _log, ask = await started(state, [[]], "Web down")
    session = next(iter(gateway.sessions.values()))
    await ask("sre", f"release {session.sid}")
    assert "no agent" in await ask("sre", f"release {session.sid}")
    await gateway.shutdown()


async def test_release_of_an_unknown_id_lists_the_known_ones_and_asks_no_question(state):
    gateway, _c, _t, log, ask = await started(state, [[]], "Web down")
    session = next(iter(gateway.sessions.values()))
    said = await ask("sre", "release nonsense")
    assert "nonsense" in said and f"`{session.sid}`" in said
    assert len(log["messages"]) == 1
    await gateway.shutdown()


# --- a release typed under /incident opens no incident (homelabia#722) ------------------------


@pytest.mark.parametrize("text", ["release incidents-7", "  RELEASE   Incidents-7 "])
async def test_incident_release_frees_the_agent_and_opens_nothing(state, text):
    record = write_incident(state)
    gateway, _c, _t, log, ask = await started(state, [open_events(record)], "Web down")
    session = next(iter(gateway.sessions.values()))
    said = await ask("incident", text)
    assert "incidents-7` released" in said and "No incident was started" not in said
    assert session.driver is None and len(gateway.sessions) == 1 and len(log["messages"]) == 1
    # The same id again: the conversation is still there, its agent is not.
    assert "no agent" in await ask("incident", text)
    assert len(gateway.sessions) == 1 and len(log["messages"]) == 1
    await gateway.shutdown()


async def test_incident_release_of_a_question_ends_it(state):
    gateway, _c, _t, _log, ask = await started(state, [[Text("99%")]])
    await ask("sre", "how is ingress?")
    said = await ask("incident", f"release {next(iter(gateway.sessions.values())).sid}")
    assert "released" in said and "No incident was started" not in said and gateway.sessions == {}
    await gateway.shutdown()


@pytest.mark.parametrize("text", ["release", " Release ", "release pipeline", "release incidents-99", "release `a1`"])
async def test_an_incident_release_with_no_known_id_opens_nothing_and_says_how_to_start_one(state, text):
    gateway, chat, _t, log, ask = await started(state, [])
    said = await ask("incident", text)
    assert "No incident was started" in said and "more words" in said
    assert log == {} and gateway.sessions == {} and chat.posts == []
    await gateway.shutdown()


async def test_a_bare_sre_release_answers_its_usage_and_asks_no_question(state):
    gateway, _c, _t, log, ask = await started(state, [])
    said = await ask("sre", "release")
    assert "`/sre release <id>`" in said and "incident was started" not in said
    assert log == {} and gateway.sessions == {}
    await gateway.shutdown()


@pytest.mark.parametrize("text", ["release {} please", "relase {}", "CLOSE  {}"])
async def test_a_mistyped_command_on_a_live_id_releases_nothing_and_opens_nothing(state, text):
    record = write_incident(state)
    gateway, _c, _t, log, ask = await started(state, [open_events(record)], "Web down")
    session = next(iter(gateway.sessions.values()))
    for known in (session.sid, "Incidents-7"):
        said = await ask("incident", text.format(known))
        assert "`/incident release <id>`" in said and "No incident was started" in said
    assert session.driver is not None and len(gateway.sessions) == 1 and len(log["messages"]) == 1
    await gateway.shutdown()


@pytest.mark.parametrize("text", ["ingress down", "restart of incidents-7 failed", "failed incidents-7 host is down"])
async def test_a_description_beside_a_live_id_still_starts_an_incident(state, text):
    record = write_incident(state)
    gateway, _c, _t, log, ask = await started(state, [open_events(record), []], "Web down")
    await ask("incident", text)
    assert f"started an incident: {text}" in log["messages"][-1] and len(gateway.sessions) == 2
    await gateway.shutdown()


async def test_a_drill_named_after_a_live_id_is_still_a_drill(state):
    record = write_incident(state)
    gateway, _c, _t, _log, ask = await started(state, [open_events(record), []], "Web down")
    await ask("incident", "drill incidents-7")
    assert [s.conv.drill for s in gateway.sessions.values()] == [False, True]
    await gateway.shutdown()


@pytest.mark.parametrize("text", ["status share", "model incidents-7", "usage incidents-7", "help", "status"])
async def test_the_other_incident_commands_are_read_before_the_id_is_looked_for(state, text):
    record = write_incident(state)
    gateway, _c, _t, log, ask = await started(state, [open_events(record)], "Web down")
    session = next(iter(gateway.sessions.values()))
    session.sid = "share"  # so that every two-word command here ends in a live id
    said = await ask("incident", text)
    assert said and "No incident was started" not in said and "To free an idle agent" not in said
    assert session.driver is not None and len(gateway.sessions) == 1 and len(log["messages"]) == 1
    await gateway.shutdown()


async def test_a_stranger_is_not_told_which_ids_are_live(state):
    record = write_incident(state)
    gateway, chat, _t, log, _ask = await started(state, [open_events(record)], "Web down")
    ask = Asker(gateway, STRANGER)
    for text in ("relase incidents-7", "relase incidents-99", "release incidents-7 please"):
        chat.told.clear()
        assert await ask("incident", text) == ""
        assert [text for _user, text in chat.told] == ["Only listed responders can start an incident."]
    assert len(gateway.sessions) == 1 and len(log["messages"]) == 1
    await gateway.shutdown()


async def test_a_release_of_no_known_id_is_scrubbed(state):
    gateway, _c, _t, _log, ask = await started(state, [])
    said = await ask("incident", f"release {TOKEN}")
    assert "No conversation has the id" in said and TOKEN not in said
    await gateway.shutdown()


async def test_a_message_that_arrives_while_the_agent_is_stopping_is_answered(state):
    gateway, chat, _t, log, ask = await started(state, [[], [Text("heard you")]], "Web down")
    session = next(iter(gateway.sessions.values()))
    gate = asyncio.Event()
    stop = session.driver.stop

    async def slow_stop():
        await gate.wait()
        await stop()

    session.driver.stop = slow_stop
    releasing = asyncio.create_task(ask("sre", f"release {session.sid}"))
    await settle()
    await gateway.on_message(Incoming(HUB, OWNER, "one more", "9.0", thread="0.5"))
    await settle()
    gate.set()
    await releasing
    await settle()
    assert "heard you" in chat.texts() and any("one more" in message for message in log["messages"])
    assert live(gateway) == 1
    await gateway.shutdown()


async def test_release_keeps_a_security_conversations_triage(state):
    gateway, _c, _t, _log, ask = await started(state, [[]], "Web down")
    session = next(iter(gateway.sessions.values()))
    session.conv.origin, session.conv.triage_token = SECURITY, "a" * 32
    await ask("sre", f"release {session.sid}")
    assert session.conv.triage_token == "a" * 32 and session.driver is None
    await gateway.shutdown()


async def test_an_id_is_not_used_again_for_another_conversation(state):
    gateway, _c, _t, _log, ask = await started(state, [[], []])
    await ask("sre", "first?")
    first = next(iter(gateway.sessions.values())).sid
    await ask("sre", f"release {first}")
    await ask("sre", "second?")
    assert next(iter(gateway.sessions.values())).sid != first
    await gateway.shutdown()


# --- the cluster (homelabia#624) ------------------------------------------------------------


async def test_status_says_when_no_cluster_is_configured(state):
    gateway, _c, _t, _log, ask = await started(state, [])
    assert "Cluster: not configured" in await ask("sre", "status")
    await gateway.shutdown()


async def test_status_says_who_the_gateway_is_on_the_cluster(state, monkeypatch):
    async def reachable():
        return "reachable as system:serviceaccount:observability:sre-harness-triage"

    monkeypatch.setattr(commands.cluster, "state", reachable)
    gateway, _c, _t, _log, ask = await started(state, [])
    said = await ask("sre", "status")
    assert "Cluster: reachable as system:serviceaccount:observability:sre-harness-triage" in said
    await gateway.shutdown()


async def test_status_says_slow_for_a_cluster_that_is_late_not_down(state, monkeypatch):
    """homelabia#659: a cold kubectl behind a busy disk is 'slow', and the other sources still answer."""

    async def late():
        return commands.cluster.slow()

    monkeypatch.setattr(commands.cluster, "state", late)
    gateway, _c, _t, _log, ask = await started(state, [])
    said = await ask("sre", "status")
    assert "Cluster: slow (no answer in 10s)" in said
    assert "unreachable" not in said
    assert "GitHub: not configured" in said
    await gateway.shutdown()


# --- the writer App's token (homelabia#623) ---------------------------------------------------


async def test_status_says_when_no_github_token_is_configured(state):
    gateway, _c, _t, _log, ask = await started(state, [])
    assert "GitHub: not configured" in await ask("sre", "status")
    await gateway.shutdown()


async def test_status_says_who_the_github_token_acts_as(state, monkeypatch, tmp_path):
    now = time.time()
    meta = {"login": "sre-harness-writer[bot]", "minted_at": now - 750, "expires_at": now + 2850}
    (tmp_path / "token.json").write_text(json.dumps(meta), encoding="utf-8")
    monkeypatch.setenv("SRE_GITHUB_TOKEN_FILE", str(tmp_path / "token"))
    gateway, _c, _t, _log, ask = await started(state, [])
    said = await ask("sre", "status")
    assert "GitHub: token as sre-harness-writer[bot], minted 12m ago, 47m left" in said
    await gateway.shutdown()
