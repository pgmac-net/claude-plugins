"""A conversation that knows the harness scripts by a path they have left (homelabia#716)."""

from __future__ import annotations

import json

import pytest

from fakes import settle
from sre_gateway import harness
from sre_gateway.agent import Text
from sre_gateway.chat import Incoming
from test_commands import started  # pylint: disable=wrong-import-order
from test_gateway import OWNER, make, opened, write_incident  # pylint: disable=wrong-import-order
from test_runner import FakeFeed, alert, opened_auto  # pylint: disable=wrong-import-order
from test_runner import make as make_runner  # pylint: disable=wrong-import-order

OLD = "/srv/old-checkout/plugins/sre-harness/scripts"
ADD = "timeline.py add --incident catalog-12 --type discovery --text 'iowait 33% (user 14%)'"


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def ask(command, call_id="t-1", description="write the finding to the timeline"):
    return ("ask", "Bash", {"command": command, "description": description}, call_id)


async def say(gateway, session, text="look", ts="50.0"):
    await gateway.on_message(Incoming(session.conv.channel, OWNER, text, ts))
    await settle()


# --- a call by the old path ---------------------------------------------------------------


async def test_a_triage_is_told_where_the_script_is_and_to_run_it_again(state):
    incident = write_incident(state, number=12)
    log: dict = {}
    script = [[*opened_auto(incident), ask(f"uv run {OLD}/{ADD}")]]
    gateway, chat, records, _policies = make_runner(state, script, log, FakeFeed([alert()]))
    await gateway.alert_triage.poll_once()
    await settle(60)
    answer = log["answers"][-1]
    assert not answer.allow and chat.approvals == []
    assert f"uv run {harness.SCRIPTS}/timeline.py" in answer.message and "again" in answer.message
    assert "Do not retry" not in answer.message
    assert [(r.outcome, r.reason) for r in records] == [("refused", "a harness script at a path that does not exist")]
    await gateway.shutdown()


async def test_no_approver_is_asked_to_run_a_script_that_is_not_there(state):
    gateway, chat, _t, records, session, log = await opened(state, [[ask(f"uv run {OLD}/{ADD}")]])
    await say(gateway, session)
    assert chat.approvals == [] and str(harness.SCRIPTS) in log["answers"][-1].message
    assert records[-1].outcome == "refused"
    await gateway.shutdown()


async def test_a_question_is_told_too(state):
    gateway, _chat, _t, log, sre = await started(state, [[ask(f"uv run {OLD}/slo.py status")]])
    await sre("sre", "where does the ingress SLO stand?")
    await settle()
    assert f"{harness.SCRIPTS}/slo.py" in log["answers"][-1].message
    logs = [path.read_text(encoding="utf-8") for path in (state / "gateway" / "questions").glob("*.jsonl")]
    assert any(json.loads(line)["event"] == "refused" for text in logs for line in text.splitlines())
    await gateway.shutdown()


@pytest.mark.parametrize(
    "command",
    [
        f"uv run {harness.SCRIPTS}/timeline.py add --text x",  # where it is
        f"uv run {OLD}/other.py add",  # not one of the harness's
        f"rm {OLD}/timeline.py",
        f"echo uv run {OLD}/timeline.py",
        f"uv run {harness.SCRIPTS}/timeline.py add --text 'uv run {OLD}/timeline.py failed'",
        "uv run scripts/timeline.py add",
        "",
    ],
)
def test_other_commands_are_not_taken_for_a_moved_script(command):
    assert harness.moved_script(command) is None


def test_a_script_that_exists_elsewhere_is_left_to_the_usual_rules(tmp_path):
    (tmp_path / "timeline.py").write_text("", encoding="utf-8")
    assert harness.moved_script(f"uv run {tmp_path}/timeline.py add") is None
    assert harness.moved_script(f"  uv run {OLD}/timeline.py add") == "timeline.py"
    assert harness.moved_script(f"python3 {OLD}/timeline.py add") == "timeline.py"


async def test_a_triage_is_told_how_to_write_a_timeline_entry_that_was_refused_for_its_shape(state):
    incident = write_incident(state, number=12)
    log: dict = {}
    script = [[*opened_auto(incident), ask(f"uv run {harness.SCRIPTS}/timeline.py add --text 'one\ntwo'")]]
    gateway, _chat, _records, _policies = make_runner(state, script, log, FakeFeed([alert()]))
    await gateway.alert_triage.poll_once()
    await settle(60)
    assert "on one line" in log["answers"][-1].message
    await gateway.shutdown()


# --- a resumed conversation ---------------------------------------------------------------


async def restarted(state, script):
    log: dict = {}
    gateway, *_ = make(state, script, log)
    gateway.load()
    await settle()
    return gateway, log, next(iter(gateway.sessions.values()))


@pytest.mark.parametrize("known", [OLD, ""])
async def test_a_resumed_conversation_is_told_once_where_the_scripts_are(state, known):
    gateway, _c, _t, _r, session, _log = await opened(state)
    assert session.conv.scripts == str(harness.SCRIPTS)
    session.conv.scripts = known  # '' is a conversation saved before the field existed
    await gateway.shutdown()
    gateway, log, session = await restarted(state, [[Text("one")], [Text("two")]])
    await say(gateway, session)
    await say(gateway, session, "and now?", "51.0")
    first, second = log["messages"]
    assert log["starts"] == ["session-1"], "it must have resumed"
    assert str(harness.SCRIPTS) in first and "refus" in first and first.endswith("look")
    assert str(harness.SCRIPTS) not in second
    await gateway.shutdown()


async def test_a_new_conversation_or_an_unmoved_one_is_told_nothing(state):
    gateway, _c, _t, _r, _session, log = await opened(state)
    assert not any("have moved" in message for message in log["messages"])
    await gateway.shutdown()
    gateway, log, session = await restarted(state, [[Text("one")]])
    await say(gateway, session)
    assert "have moved" not in log["messages"][0]
    await gateway.shutdown()
