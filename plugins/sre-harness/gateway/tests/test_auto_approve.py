"""The gateway runs a read-only shell command without asking, and records and shows it (homelabia#656, ADR 0040)."""

from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from fakes import FakeDriver, settle
from sre_gateway import harness
from sre_gateway.__main__ import read_only_rules
from sre_gateway.agent import SdkDriver, ToolCall, ToolOutput
from sre_gateway.auto_approve import LINE_LIMIT, ReadOnlyRules, ran_line
from sre_gateway.chat import Incoming
from sre_gateway.opencode import OpenCodeDriver
from sre_gateway.pi import PiDriver
from sre_gateway.security import SECURITY
from sre_gateway.session import TRIAGE
from test_commands import started  # pylint: disable=wrong-import-order
from test_gateway import OWNER, TOKEN, opened, write_incident  # pylint: disable=wrong-import-order
from test_runner import FakeFeed, alert, only, opened_auto  # pylint: disable=wrong-import-order
from test_runner import make as make_runner  # pylint: disable=wrong-import-order

READ = "grep -n web notes.md | head -5"
WRITE = "rm notes.md"


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def read_rules(state):
    """A site with one file to read and one key that may not be."""
    site = state / "site"
    site.mkdir()
    (site / "notes.md").write_text("web\n", encoding="utf-8")
    (state / ".ssh").mkdir()
    (state / ".ssh" / "id").write_text("secret", encoding="utf-8")
    policy = harness.tool_policy.Policy.from_rules(harness.chat_policy.rules({}), home=state)
    return ReadOnlyRules(policy=policy, cwd=site)


@pytest.fixture
def rules(state):
    return read_rules(state)


def ask(command, call_id="t-9"):
    return ("ask", "Bash", {"command": command, "description": "check the web config for the failing host"}, call_id)


async def incident_turn(state, rules, command):
    gateway, chat, _t, records, session, log = await opened(state, [[ask(command)]], read_only=rules)
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "look", "50.0"))
    await settle()
    return gateway, chat, records, log


# --- incidents ---------------------------------------------------------------------


async def test_a_read_only_command_runs_without_asking_and_is_recorded_and_shown(state, rules):
    gateway, chat, records, log = await incident_turn(state, rules, READ)
    assert chat.approvals == []
    assert log["answers"][-1].allow
    decision = records[-1]
    assert (decision.outcome, decision.approver, decision.tool_use_id) == ("auto-approved", None, "t-9")
    assert decision.reason == "read-only: grep, head"
    assert f"Ran without asking (read-only: grep, head): `{READ}`" in chat.texts()
    await gateway.shutdown()


async def test_a_piped_harness_read_runs_and_without_session_rules_a_write_asks(state, rules):
    """homelabia#723: the real scripts directory of the gateway is the one the judge accepts."""
    scripts = harness.SCRIPTS
    gateway, chat, records, log = await incident_turn(state, rules, f"uv run {scripts}/kube_read.py get pods | head")
    assert chat.approvals == [] and log["answers"][-1].allow
    assert records[-1].reason == "read-only: kube_read.py, head"
    await gateway.shutdown()
    gateway, chat, _t, _records, session, _log = await opened(
        state, [[ask(f"uv run {scripts}/timeline.py add --type action --text x | tail -1")]], read_only=rules
    )
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "look", "51.0"))
    await settle()
    assert len(chat.approvals) == 1
    await gateway.shutdown()


async def test_a_mutation_still_asks(state, rules):
    gateway, chat, records, _log = await incident_turn(state, rules, WRITE)
    assert len(chat.approvals) == 1
    assert not any(r.outcome == "auto-approved" for r in records)
    assert not any("Ran without asking" in text for text in chat.texts())
    await gateway.shutdown()


async def test_a_read_of_a_denied_path_still_asks(state, rules):
    gateway, chat, _records, _log = await incident_turn(state, rules, "cat ~/.ssh/id")
    assert len(chat.approvals) == 1
    await gateway.shutdown()


async def test_with_the_site_switch_off_it_asks_as_before(state):
    gateway, chat, _t, _records, session, _log = await opened(state, [[ask(READ)]], read_only=None)
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "look", "50.0"))
    await settle()
    assert len(chat.approvals) == 1
    await gateway.shutdown()


async def test_a_record_that_cannot_be_written_approves_nothing(state, rules):
    def broken(decision):
        if decision.outcome == "auto-approved":
            raise OSError("log is closed")

    gateway, chat, _t, _records, session, log = await opened(state, [[ask(READ)]], read_only=rules)
    gateway.auto_approve.record = broken
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "look", "50.0"))
    await settle()
    assert len(chat.approvals) == 1, "a failed audit write must fall back to asking"
    assert "auto-approval failed" in (session.last_problem or "")
    assert "answers" not in log, "the agent must still be waiting on the approval"
    assert not any("Ran without asking" in text for text in chat.texts())
    await gateway.shutdown()


async def test_a_security_triage_never_runs_without_asking(state, rules):
    gateway, _chat, _t, _records, session, _log = await opened(state, [], read_only=rules)
    session.conv.origin = SECURITY
    answer = await gateway.auto_approve.answer(session, "Bash", {"command": READ}, "t-1")
    assert answer is None
    session.conv.origin = None
    assert await gateway.auto_approve.answer(session, "Bash", {"command": READ}, "t-2")
    await gateway.shutdown()


async def test_only_shell_commands_are_judged(state, rules):
    gateway, _chat, _t, _records, session, _log = await opened(state, [], read_only=rules)
    edit = {"file_path": str(rules.cwd / "notes.md"), "old_string": "web", "new_string": "x"}
    assert await gateway.auto_approve.answer(session, "Edit", edit, "t-1") is None
    assert await gateway.auto_approve.answer(session, "Bash", {}, "t-2") is None
    await gateway.shutdown()


# --- unattended triage and questions --------------------------------------------------


async def test_an_unattended_triage_reads_without_asking_but_still_refuses_a_change(state, rules):
    incident = write_incident(state, number=12)
    incident["id"] = "catalog-12"
    (state / "xdg" / "sre-harness" / "incidents" / "catalog-12.json").write_text(json.dumps(incident))
    script = [[*opened_auto(incident), ask(READ, "t-1"), ask(WRITE, "t-2")]]
    log: dict = {}
    gateway, chat, records, _policies = make_runner(state, script, log, FakeFeed([alert()]), read_only=rules)
    await gateway.alert_triage.poll_once()
    await settle(60)
    assert chat.approvals == []
    read, write = log["answers"][-2:]
    assert read.allow and not write.allow
    assert [r.outcome for r in records] == ["auto-approved", "refused"]
    await gateway.shutdown()


async def test_a_question_reads_without_asking_and_logs_it(state, rules):
    gateway, chat, _t, log, sre = await started(state, [[ask(READ, "t-1"), ask(WRITE, "t-2")]], read_only=rules)
    await sre("sre", "why is web slow?")
    await settle()
    read, write = log["answers"][-2:]
    assert read.allow and not write.allow
    assert chat.approvals == []
    records = [
        json.loads(line)
        for path in (state / "gateway" / "questions").glob("*.jsonl")
        for line in path.read_text(encoding="utf-8").splitlines()
    ]
    auto = only(r for r in records if r["event"] == "auto_approved")
    assert (auto["tool_use_id"], auto["rule"]) == ("t-1", "read-only: grep, head")
    assert any(r["event"] == "refused" and r["tool_use_id"] == "t-2" for r in records)
    await gateway.shutdown()


# --- the chat line ------------------------------------------------------------------


def test_the_line_is_cut_short_and_keeps_the_rule():
    line = ran_line("grep x " + "a" * 500, "read-only: grep")
    assert line.startswith("Ran without asking (read-only: grep): `grep x a")
    assert len(line) < LINE_LIMIT + 60 and line.endswith("…`")


async def test_the_line_is_scrubbed_like_every_post(state, rules):
    gateway, chat, _records, _log = await incident_turn(state, rules, f"grep -c {TOKEN} notes.md")
    assert any("Ran without asking" in text and "[REDACTED]" in text for text in chat.texts())
    assert not any(TOKEN in text for text in chat.texts())
    await gateway.shutdown()


# --- the shell's directory (security review of #118) --------------------------------


async def test_after_a_call_that_moves_the_shell_a_relative_read_asks(state, rules):
    moved = [ToolCall("t-c", "Bash", {"command": "cd /tmp && touch x"}), ToolOutput("t-c", "", False)]
    gateway, chat, _t, _records, session, _log = await opened(state, [[*moved, ask(READ)]], read_only=rules)
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "look", "50.0"))
    await settle()
    assert len(chat.approvals) == 1, "the shell may be anywhere: a relative path cannot be judged"
    assert session.shell_dir is None
    await gateway.shutdown()


async def test_an_auto_approved_cd_forgets_the_directory(state, rules):
    script = [[ask(f"cd {rules.cwd} && cat notes.md", "t-1"), ask(READ, "t-2")]]
    gateway, chat, _t, records, session, log = await opened(state, script, read_only=rules)
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "look", "50.0"))
    await settle()
    assert log["answers"][0].allow
    assert len(chat.approvals) == 1, "the relative read after a cd must ask"
    assert [r.tool_use_id for r in records if r.outcome == "auto-approved"] == ["t-1"]
    await gateway.shutdown()


async def test_an_absolute_cd_still_passes_once_the_directory_is_unknown(state, rules):
    gateway, _chat, _t, _records, session, _log = await opened(state, [], read_only=rules)
    session.shell_cwd = None
    ok = await gateway.auto_approve.answer(session, "Bash", {"command": f"cd {rules.cwd} && wc -l notes.md"}, "t-3")
    assert ok is not None and ok.allow
    assert await gateway.auto_approve.answer(session, "Bash", {"command": READ}, "t-4") is None
    await gateway.shutdown()


async def test_a_started_agent_is_back_in_the_site_root(state, rules):
    gateway, _chat, _t, _records, session, _log = await opened(state, [], read_only=rules)
    assert session.shell_cwd == rules.cwd
    await gateway.shutdown()


# --- what makes the directory unknown (homelabia#715) ---------------------------------

COMMENTED = "cat notes.md  # read-only: what the previous agent did"


def refused(command, call_id):
    """A call with no description: refused before anyone is asked, so it never runs."""
    return ("ask", "Bash", {"command": command}, call_id)


async def reads_after(state, rules, *before):
    gateway, chat, _t, _records, session, log = await opened(state, [[*before, ask(READ, "t-r")]], read_only=rules)
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "look", "50.0"))
    await settle()
    return gateway, chat, session, log


@pytest.mark.parametrize("command", [COMMENTED, "cd /tmp && touch x"])
@pytest.mark.parametrize("reported", ["before", "after", "never"])
async def test_a_refused_call_moves_nothing(state, rules, command, reported):
    """Claude Code reports a call beside its permission request, in either order."""
    call = ToolCall("t-x", "Bash", {"command": command})
    events = {
        "before": [call, refused(command, "t-x")],
        "after": [refused(command, "t-x"), call],
        "never": [refused(command, "t-x")],
    }[reported]
    gateway, chat, session, log = await reads_after(state, rules, *events)
    assert [answer.allow for answer in log["answers"]] == [False, True]
    assert chat.approvals == [] and session.shell_dir == rules.cwd
    await gateway.shutdown()


async def test_a_refused_call_does_not_hide_an_earlier_move(state, rules):
    moved = ToolCall("t-c", "Bash", {"command": "cd /tmp && touch x"})
    gateway, chat, session, _log = await reads_after(state, rules, moved, refused(COMMENTED, "t-x"))
    assert len(chat.approvals) == 1 and session.shell_dir is None
    await gateway.shutdown()


async def test_a_call_waiting_for_an_answer_may_still_move_the_shell(state, rules):
    gateway, chat, _t, _records, session, _log = await opened(state, [[ask("cd /tmp && touch x")]], read_only=rules)
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "look", "50.0"))
    await settle()
    assert len(chat.approvals) == 1 and session.shell_dir is None
    await gateway.shutdown()


async def test_an_agent_with_a_new_shell_for_each_call_is_always_in_the_site_root(state, rules, monkeypatch):
    monkeypatch.setattr(FakeDriver, "fresh_shell", True, raising=False)
    moved = ToolCall("t-c", "Bash", {"command": "cd /tmp && touch x"})
    gateway, chat, session, _log = await reads_after(state, rules, moved)
    assert chat.approvals == [] and session.shell_dir == rules.cwd
    await gateway.shutdown()


def test_only_opencode_go_says_its_shell_is_new_each_time():
    assert OpenCodeDriver.fresh_shell
    assert not getattr(SdkDriver, "fresh_shell", False) and not getattr(PiDriver, "fresh_shell", False)


# --- harness scripts in a line (homelabia#730) ----------------------------------------


def listed(script_and_args):
    return f"uv run {harness.SCRIPTS}/{script_and_args} --incident example-7 2>&1 | tail -3"


@pytest.fixture
def wired(rules):
    """The rules as the gateway builds them, with the test's home and site."""
    built = read_only_rules({}, rules.cwd)
    return replace(built, policy=rules.policy)


async def test_an_allow_listed_script_in_a_line_runs_and_is_not_called_a_read(state, wired):
    command = listed("timeline.py export")
    gateway, chat, records, log = await incident_turn(state, wired, command)
    assert chat.approvals == [] and log["answers"][-1].allow
    assert records[-1].outcome == "auto-approved"
    assert records[-1].reason == "allow-listed harness script: timeline.py; read-only: tail"
    assert any(
        "Ran without asking (allow-listed harness script: timeline.py; read-only: tail)" in t for t in chat.texts()
    )
    await gateway.shutdown()


@pytest.mark.parametrize("call", ["incident.py close", "audit.py record", "autonomy.py run"])
async def test_a_script_that_needs_its_own_line_or_an_approval_still_asks(state, wired, call):
    gateway, chat, _records, _log = await incident_turn(state, wired, listed(call))
    assert len(chat.approvals) == 1
    await gateway.shutdown()


def test_each_kind_of_session_is_judged_by_its_own_rules(wired):
    def rules_of(question=False, policy="chat"):
        return wired.of(SimpleNamespace(question=question, conv=SimpleNamespace(policy=policy)))

    assert rules_of() is wired.sessions["chat"]
    assert rules_of(policy=TRIAGE) is wired.sessions["triage"]
    assert rules_of(question=True) is wired.sessions["question"]
    assert rules_of(question=True, policy=TRIAGE) is wired.sessions["question"]


async def test_a_triage_may_not_commit_the_audit_log_in_a_line(state, wired):
    incident = write_incident(state, number=12)
    incident["id"] = "catalog-12"
    (state / "xdg" / "sre-harness" / "incidents" / "catalog-12.json").write_text(json.dumps(incident))
    asks = [ask(listed("timeline.py due"), "t-1"), ask(listed("audit.py commit"), "t-2")]
    log: dict = {}
    script = [[*opened_auto(incident), *asks]]
    gateway, chat, records, _policies = make_runner(state, script, log, FakeFeed([alert()]), read_only=wired)
    await gateway.alert_triage.poll_once()
    await settle(60)
    assert chat.approvals == []
    assert [answer.allow for answer in log["answers"][-2:]] == [True, False]
    assert [r.outcome for r in records] == ["auto-approved", "refused"]
    await gateway.shutdown()


async def test_a_question_may_not_write_a_timeline_in_a_line(state, wired):
    asks = [ask(listed("chart.py list"), "t-1"), ask(listed("timeline.py add"), "t-2")]
    gateway, chat, _t, log, sre = await started(state, [asks], read_only=wired)
    await sre("sre", "why is web slow?")
    await settle()
    assert [answer.allow for answer in log["answers"][-2:]] == [True, False]
    assert chat.approvals == []
    await gateway.shutdown()
