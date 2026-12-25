"""A harness script the session may run alone may also be joined or piped (homelabia#730, ADR 0040)."""

from __future__ import annotations

import json
from pathlib import Path

import chat_policy
import pytest
import read_only
import tool_policy

ASKS = json.loads((Path(__file__).parent / "fixtures" / "historic_asks.json").read_text(encoding="utf-8"))
KINDS = {"chat": chat_policy.rules, "triage": chat_policy.triage_rules, "question": chat_policy.question_rules}


@pytest.fixture(name="scripts")
def fixture_scripts(monkeypatch, tmp_path):
    scripts = tmp_path / "plugin" / "scripts"
    scripts.mkdir(parents=True)
    monkeypatch.setattr(chat_policy, "SCRIPTS", scripts)
    return scripts


@pytest.fixture(name="judge")
def fixture_judge(scripts, tmp_path):
    (tmp_path / "site").mkdir()
    (tmp_path / "site" / "notes.md").write_text("hello\n", encoding="utf-8")
    policies = {kind: tool_policy.Policy.from_rules(rules({}, scripts), home=tmp_path) for kind, rules in KINDS.items()}

    def judge(command, kind="chat", cwd=tmp_path / "site"):
        line = command.replace("{s}", str(scripts)).replace("{home}", str(tmp_path))
        return read_only.judge(line, policies["chat"], cwd, policies.get(kind))

    return judge


ADD = "uv run {s}/timeline.py add --incident example-7 --type discovery"


@pytest.mark.parametrize(
    "command",
    [
        "uv run {s}/chart.py nagios web 'Root partition' --period day -o ~/evidence/x.png 2>&1 | tail -20",
        'uv run {s}/chart.py nagios web disk -o /tmp/x.png; echo "exit=ok"',
        'uv run {s}/chart.py prom \'100 * free{host="web"} / size{host="web"}\' --since 7d -o /tmp/x.png | tail -5',
        "uv run {s}/chart.py list --incident example-7; echo ====; uv run {s}/chart.py note --help",
        "uv run {s}/timeline.py due --incident example-7; date -u",
        "uv run {s}/timeline.py export --incident example-7 2>&1 | tail -40",
        ADD + " --text 'load is back; nothing to reboot (yet) ~30s' | tail -1",
        "uv run {s}/incident.py set --incident example-7 --phase mitigation && uv run {s}/timeline.py due",
        "uv run {s}/assist.py severity --impact 'a drill' 2>&1 | head",
        "uv run {s}/audit.py commit --incident example-7 2>&1 | tail -5",
        "uv run {s}/incident.py gc --apply --incident example-7 | cat",
        "uv run {s}/alerts.py --help 2>&1 | head -30",
        "uv run {s}/catalog_sync.py --check; echo done",
        "uv run {s}/kube_read.py logs web-0 --tail 50 | tail -5; uv run {s}/chart.py list --incident example-7",
    ],
)
def test_a_script_the_session_may_run_alone_joins_a_line(judge, command):
    for cwd in (Path("/"), None):
        result = judge(command, cwd=cwd)
        assert result.runs and result.listed and not result.read_only, f"{command!r} asked: {result.reason}"


def test_without_the_sessions_rules_only_reads_run(judge):
    assert not judge("uv run {s}/timeline.py due | cat", kind=None).runs


def test_a_line_of_reads_is_still_called_read_only(judge):
    result = judge("uv run {s}/kube_read.py get pods | head")
    assert result.read_only and result.runs and not result.listed
    assert result.reason == "read-only: kube_read.py, head"


def test_the_reason_does_not_call_a_script_that_may_write_a_read(judge):
    assert judge("uv run {s}/chart.py list | head").reason == "allow-listed harness script: chart.py; read-only: head"
    assert judge("uv run {s}/chart.py list 2>&1").reason == "allow-listed harness script: chart.py"


DUE = "uv run {s}/timeline.py due"


@pytest.mark.parametrize(
    "command",
    [
        # Not allowed alone either.
        "uv run {s}/audit.py record --kind approval --text x | cat",
        "uv run {s}/slo.py generate | cat",
        "uv run {s}/slo.py dashboard | cat",
        "uv run {s}/catalog_sync.py | cat",
        "uv run {s}/budget.py snapshot --out /tmp/x | cat",
        "uv run {s}/stpa.py render web | cat",
        "uv run {s}/report.py --history x --out /tmp/x | cat",
        "uv run {s}/srectl.py incident open | cat",
        "uv run {s}/security_triage.py submit --issue x | cat",
        "uv run {s}/timeline_graphic.py draw --model x -o /tmp/x.png | cat",
        "uv run {s}/read_only.py | cat",
        # An option that is denied alone.
        "uv run {s}/audit.py commit --offline | cat",
        "uv run {s}/audit.py commit --'of'fline | cat",
        "uv run {s}/incident.py gc --ignore-issue-state | cat",
        "uv run {s}/incident.py gc --discard-spool | cat",
        "uv run {s}/trends.py --pirs /tmp | cat",
        "uv run {s}/trends.py --json --pi=/tmp | cat",
        # The gateway follows these by their output and exit status; the last changes a system.
        "uv run {s}/incident.py open --title x --severity P1 | tail -1",
        "uv run {s}/incident.py attach example-7; date",
        "uv run {s}/incident.py promote --by x | cat",
        "uv run {s}/incident.py close --incident example-7 || echo failed",
        "uv run {s}/incident.py dismiss --by x --reason y | cat",
        "date; uv run {s}/share.py /tmp/x.png",
        "uv run {s}/autonomy.py run --command x | cat",
        # Another site, a file to write, another command's output to post.
        "uv run {s}/timeline.py --site /tmp/x due | cat",
        "uv run {s}/timeline.py due --sit=/tmp/x | cat",
        "uv run {s}/timeline.py export --out /tmp/x | cat",
        "uv run {s}/timeline.py export --ou=/tmp/x | cat",
        "cat notes.md | " + ADD,
        "date | uv run {s}/chart.py list",
        # How the script is named, and what the shell would change.
        "cd {home}/site && " + DUE,
        "uv run {s}/../scripts/timeline.py due | cat",
        "uv run '{s}/timeline.py' due | cat",
        "uv run {s}/timeline.py 'due' | cat",
        "uv run {s}/timeline.py d* | cat",
        "uv run --with x {s}/timeline.py due | cat",
        "python3 {s}/timeline.py due | cat",
        "uv run /tmp/timeline.py due | cat",
        "uv run timeline.py due | cat",
        "TZ=UTC " + DUE + " | cat",
        ADD + ' --text "$(id)" | cat',
        ADD + ' --text "`id`" | cat',
        ADD + ' --text "$HOME" | cat',
        ADD + " --text 'a\nb' | cat",
        # The rest of the line.
        DUE + " | python3 -c 'print(1)'",
        DUE + " | sh",
        DUE + " | tee x",
        DUE + " > x",
        DUE + " && rm notes.md",
        DUE + " & date",
        DUE + "; cat ~/.ssh/key",
        "for i in 1 2; do " + DUE + "; done",
    ],
)
def test_near_misses_still_ask(judge, tmp_path, command):
    for cwd in (tmp_path / "site", None):
        result = judge(command, cwd=cwd)
        assert not result.runs, f"{command!r} would run: {result.reason}"
        assert result.reason


@pytest.mark.parametrize("kind", ["triage", "question"])
def test_a_script_withheld_from_a_session_is_withheld_in_a_line_too(judge, kind):
    withheld = {"triage": chat_policy.TRIAGE_WITHHELD, "question": chat_policy.QUESTION_WITHHELD}[kind]
    for call in withheld:
        assert not judge(f"uv run {{s}}/{call} --incident example-7 | cat", kind).runs, call


def test_a_question_may_draw_and_a_triage_may_write_its_timeline(judge):
    assert judge("uv run {s}/chart.py nagios web disk -o /tmp/x.png | tail", "question").runs
    assert judge(ADD + " --text x | tail -1", "triage").runs
    assert not judge(ADD + " --text x | tail -1", "question").runs


@pytest.mark.parametrize("kind", KINDS)
def test_a_line_gives_a_session_nothing_it_does_not_have_alone(judge, scripts, tmp_path, kind):
    """Every harness call, in every kind of session: if it runs in a line, it runs without asking alone."""
    policy = tool_policy.Policy.from_rules(KINDS[kind]({}, scripts), home=tmp_path)
    calls = {*chat_policy.HARNESS_CALLS, *chat_policy.SECURITY_CALLS, "audit.py record", "slo.py generate"}
    for call in sorted(calls):
        alone = tool_policy.decide(policy, "Bash", {"command": f"uv run {scripts}/{call}"}, Path("/")).decision
        if judge(f"uv run {{s}}/{call} | cat", kind).runs:
            assert alone == tool_policy.ALLOW, call


def test_past_requests_that_now_run_hold_no_mutation(monkeypatch, tmp_path):
    """The replay of test_read_only_replay.py, with the rules of an incident. Each was read by hand."""
    monkeypatch.setattr(chat_policy, "SCRIPTS", Path("/opt/sre-harness/plugin/scripts"))
    policy = tool_policy.Policy.from_rules(chat_policy.rules({}, chat_policy.SCRIPTS), home=tmp_path)
    judged = [(ask, read_only.judge(ask["command"], policy, tmp_path, policy)) for ask in ASKS]
    listed = [ask for ask, verdict in judged if verdict.listed]
    assert [ask["command"] for ask in listed if ask["mutates"]] == []
    assert len(listed) == 17


def test_only_the_harness_own_scripts_join_a_line_whatever_the_rules_allow(scripts, tmp_path):
    """A second layer: a site cannot allow a uv command, so no real rule set gets this far."""
    rules = chat_policy.rules({}, scripts)
    rules["allow"].append("Bash(uv run /srv/tools/report.py *)")
    policy = tool_policy.Policy.from_rules(rules, home=tmp_path)
    alone = "uv run /srv/tools/report.py --month"
    assert tool_policy.decide(policy, "Bash", {"command": alone}, Path("/")).decision == tool_policy.ALLOW
    assert not read_only.judge(f"{alone} | cat", policy, tmp_path, policy).runs
