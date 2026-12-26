"""A command the audit log cuts short is judged as it was before the cut (homelabia#731)."""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import time
from pathlib import Path

import audit
import audit_hook
import pytest
import redact
import shell_mutations
import unauthorised

HOOK = Path(audit_hook.__file__)
# The note that raised the false alarm had words like these. The cut falls inside its quotes.
PROSE = "Rolled out by the owner; to undo it, git revert the pin and run ansible-playbook again. " * 40
NOTE = f"uv run {shell_mutations.SCRIPTS_DIR}/timeline.py add --type action --text '{PROSE}'"
CHANGE = "kubectl delete ns shop"
FILLER = "echo " + "a" * redact.MAX_STRING
INCIDENT = "example-7"


@pytest.fixture(autouse=True)
def fixture_state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    audit_hook.bind("s1", INCIDENT)


def ran(command: str, *events: str) -> None:
    for event in events or ("PreToolUse", "PostToolUse"):
        call = {"hook_event_name": event, "tool_name": "Bash", "tool_input": {"command": command}}
        audit_hook.handle({"session_id": "s1", **call})


def approved(command: str) -> None:
    args = audit.build_parser().parse_args(["record", "--kind", "approval", "--text", "ok", "--command", command])
    args.command = args.command_text
    audit.cmd_record(args, {"id": INCIDENT}, {}, Path("/"))


def records() -> list[dict]:
    return [json.loads(line) for line in audit_hook.spool_path(INCIDENT).read_text(encoding="utf-8").splitlines()]


def reported() -> list[list[str]]:
    result = audit.verify(audit.read_log(INCIDENT))
    assert result["chain_intact"]
    return [found["segments"] for found in result["unauthorised_mutations"]]


def test_a_long_harmless_note_is_not_reported():
    ran(NOTE)
    logged = records()[0]
    assert "[truncated;" in logged["input"]["command"], "the test needs a command the log cuts"
    assert shell_mutations.is_mutation(logged["input"]["command"]), "and one that looks like a change once cut"
    assert logged["mutations"] == {"total": 0, "unseen": 0}
    assert reported() == []


def test_a_change_in_the_part_cut_off_is_reported():
    ran(f"{FILLER}; {CHANGE}")
    assert CHANGE not in records()[0]["input"]["command"]
    assert reported() == [[unauthorised.CUT_OFF]]


def test_a_change_hidden_after_a_harmless_note_is_reported():
    ran(f"{NOTE}; {CHANGE}")
    assert len(reported()) == 1


def test_a_change_hidden_behind_text_that_no_longer_parses_is_reported():
    ran(f"echo '{'a' * redact.MAX_STRING}'; {CHANGE}")
    logged = records()[0]["input"]["command"]
    assert shell_mutations.units(logged) is None and not shell_mutations.is_mutation(logged)
    assert reported() == [[logged]]


def test_a_call_seen_only_when_it_completed_is_judged_too():
    ran(f"{FILLER}; {CHANGE}", "PostToolUse")
    ran(NOTE, "PostToolUse")
    assert reported() == [[unauthorised.CUT_OFF]]


def test_an_approved_change_in_sight_does_not_cover_one_cut_off():
    approved(CHANGE)
    ran(f"{CHANGE}; {FILLER}; kubectl delete ns other")
    assert reported() == [[unauthorised.CUT_OFF]]


def test_a_cut_command_whose_changes_are_all_in_sight_and_approved_is_not_reported():
    approved(CHANGE)
    ran(f"{CHANGE}; {FILLER}")
    assert records()[1]["mutations"] == {"total": 1, "unseen": 0}
    assert reported() == []


@pytest.mark.parametrize(
    ("allowed", "command"),
    [
        # A redirect to a long path: its end, and the words after it, are cut off.
        (CHANGE, f"echo {'a' * 1900}; {CHANGE} > /tmp/{'b' * 200} --all"),
        (CHANGE, f"echo {'a' * 1900}; {CHANGE} > /tmp/{'b' * 200} --all; kubectl delete ns shop"),
        # The change inside is the same, and the command that holds it is not.
        (f"sh -c '{CHANGE}'", f"echo {'a' * 1900}; sh -c '{CHANGE}' > /tmp/{'b' * 200} extra"),
        ("sudo kubectl delete ns shop", f"echo {'a' * 1900}; sudo {CHANGE} > /tmp/{'b' * 200} --all"),
    ],
)
def test_an_approval_of_what_is_left_does_not_cover_a_longer_command(allowed, command):
    approved(allowed)
    ran(command)
    assert records()[1]["mutations"]["unseen"] >= 1
    assert unauthorised.CUT_OFF in reported()[0]


def test_a_redacted_change_in_sight_still_matches():
    change = "kubectl annotate ns shop password=hunter2hunter2"
    approved(change)
    ran(f"{change}; {FILLER}")
    assert "hunter2" not in audit_hook.spool_path(INCIDENT).read_text(encoding="utf-8")
    assert records()[1]["mutations"] == {"total": 1, "unseen": 0}
    assert reported() == []


@pytest.mark.parametrize(
    "command", ["a='" + "b $(c) " * 400 + "'; " + "$a; " * 1500, "a='" + "x y " * 1600 + "'; " + "$a " * 2500]
)
def test_a_line_built_to_be_slow_still_leaves_a_record_in_time(command):
    assert len(command) < shell_mutations.MAX_CLASSIFY
    started = time.monotonic()
    ran(command, "PreToolUse")
    assert time.monotonic() - started < 2.5
    assert records()[0]["mutations"] is None
    assert len(reported()) == 1


@pytest.mark.parametrize(
    "change",
    ["kubectl annotate ns shop password=hunter2hunter2", "kubectl annotate ns shop --token hunter2hunter2 -n x"],
)
def test_a_redacted_change_that_is_cut_off_is_unseen(change):
    ran(f"{change}; {FILLER}; {change} --all")
    assert records()[0]["mutations"] == {"total": 2, "unseen": 1}


def test_one_change_in_sight_does_not_stand_for_two_alike():
    approved(CHANGE)
    ran(f"{CHANGE}; {FILLER}; {CHANGE}")
    assert records()[1]["mutations"] == {"total": 2, "unseen": 1}
    assert reported() == [[unauthorised.CUT_OFF]]


def test_a_change_that_redaction_hides_is_unseen():
    """The secret's pattern takes the ';' and the next word with it, so the log shows one change with odd words."""
    approved("kubectl annotate ns shop --token [REDACTED:secret flag] delete ns other")
    ran(f"kubectl annotate ns shop --token hunter2;kubectl delete ns other; {FILLER}")
    assert records()[1]["mutations"] == {"total": 2, "unseen": 2}
    assert unauthorised.CUT_OFF in reported()[0]


def test_changes_are_matched_by_what_they_are_not_by_how_many():
    whole = f"{CHANGE}; {FILLER}; kubectl delete ns other"
    verdict = audit_hook.cut_verdict(whole, f"{CHANGE}; kubectl delete ns third")
    assert verdict == {"mutations": {"total": 2, "unseen": 1}}


@pytest.mark.parametrize("name", ["is_harness_call", "_split", "_text_fallback"])
def test_the_deadline_cannot_be_swallowed_by_the_code_it_times(monkeypatch, name):
    """is_harness_call catches OSError, and TimeoutError is one."""
    monkeypatch.setattr(audit_hook, "JUDGING_SECONDS", 0.05)
    where = Path if name == "is_harness_call" else shell_mutations
    attribute = "expanduser" if name == "is_harness_call" else name
    real = getattr(where, attribute)

    def slow(*args, **kwargs):
        time.sleep(0.2)
        return real(*args, **kwargs)

    monkeypatch.setattr(where, attribute, slow)
    end = "'" if name == "_text_fallback" else ""
    assert audit_hook.cut_verdict(f"/x/y; {FILLER}{end}", "") == {"mutations": None}


def test_a_change_past_what_redaction_scans_is_unseen():
    ran(f"echo {'a' * redact.MAX_SCAN}; {CHANGE}")
    assert records()[0]["mutations"] == {"total": 1, "unseen": 1}
    assert reported() == [[unauthorised.CUT_OFF]]


def test_the_deadline_leaves_the_callers_alarm_as_it_was():
    def mine(_signal, _frame):
        raise AssertionError

    before = signal.signal(signal.SIGALRM, mine)
    try:
        ran(NOTE)
        assert signal.getsignal(signal.SIGALRM) is mine
    finally:
        signal.signal(signal.SIGALRM, before)
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)


def test_a_change_in_sight_without_approval_is_named():
    ran(f"{CHANGE}; {FILLER}")
    assert reported() == [[CHANGE]]


def test_an_approval_of_the_whole_command_covers_it_once():
    command = f"{FILLER}; {CHANGE}"
    approved(command)
    ran(command)
    assert reported() == []
    ran(command)
    assert len(reported()) == 1


def test_an_approval_of_another_long_command_does_not_cover_it():
    approved(f"{FILLER}; kubectl delete ns other")
    ran(f"{FILLER}; {CHANGE}")
    assert len(reported()) == 1


def test_a_command_too_long_to_judge_is_reported():
    ran("echo " + "a" * (shell_mutations.MAX_CLASSIFY + 1))
    assert records()[0]["mutations"] is None
    assert len(reported()) == 1


def test_a_self_reported_command_carries_the_verdict_too():
    for command in (NOTE, f"{FILLER}; {CHANGE}"):
        args = audit.build_parser().parse_args(["record", "--kind", "command", "--text", "ran", "--command", command])
        args.command = args.command_text
        audit.cmd_record(args, {"id": INCIDENT}, {}, Path("/"))
    assert [record["mutations"] for record in records()] == [
        {"total": 0, "unseen": 0},
        {"total": 1, "unseen": 1},
    ]
    assert reported() == [[unauthorised.CUT_OFF]]


@pytest.mark.parametrize("total", [None, "0", False, -1, 0.0, []])
@pytest.mark.parametrize("whole", [True, False])
def test_only_a_plain_zero_clears_a_command(total, whole):
    """False and 0.0 equal 0 in Python; the hook writes neither."""
    ran(f"{CHANGE}; {FILLER}")
    entries = audit.read_log(INCIDENT)
    entries[0][1]["mutations"] = total if whole else {"total": total, "unseen": 0}
    assert len(unauthorised.mutations(entries)) == 1


def test_an_older_record_is_judged_by_what_is_left():
    ran(NOTE)
    ran(f"{FILLER}; {CHANGE}")
    entries = audit.read_log(INCIDENT)
    for _line, record in entries:
        record.pop("mutations", None)
    assert [found["command"] for found in unauthorised.mutations(entries)] == [entries[0][1]["input"]["command"]]


def test_the_verdict_is_under_the_hash_chain():
    ran(f"{FILLER}; {CHANGE}")
    ran("ls")
    path = audit_hook.spool_path(INCIDENT)
    text = path.read_text(encoding="utf-8")
    assert '"total": 1' in text
    path.write_text(text.replace('"total": 1', '"total": 0'), encoding="utf-8")
    assert audit.verify(audit.read_log(INCIDENT))["chain_intact"] is False


@pytest.mark.parametrize("command", ["ls", CHANGE, "x" * redact.MAX_STRING, None, 7, ["ls"]])
def test_a_command_kept_whole_has_no_verdict(command):
    assert audit_hook.cut_verdict(command, command) == {}


def test_another_tools_command_field_has_no_verdict():
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "mcp__x__y"}
    audit_hook.handle({**payload, "tool_input": {"command": NOTE}})
    assert "mutations" not in records()[0]


def test_a_failure_to_judge_still_leaves_a_record(monkeypatch):
    def fail(_command):
        raise RecursionError

    monkeypatch.setattr(shell_mutations, "changes", fail)
    ran(NOTE)
    assert [record["event"] for record in records()] == ["attempt", "complete"]
    assert records()[0]["mutations"] is None


def test_the_verdict_holds_no_text_of_the_command():
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    ran(f"{FILLER}; curl -X DELETE -H 'Authorization: token {secret}' https://example.com")
    assert secret not in audit_hook.spool_path(INCIDENT).read_text(encoding="utf-8")


def test_the_hook_as_a_program_stores_it_from_any_directory(tmp_path):
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Bash"}
    text = json.dumps({**payload, "tool_input": {"command": NOTE}})
    call = [sys.executable, "-S", str(HOOK)]
    done = subprocess.run(call, input=text, text=True, capture_output=True, cwd=tmp_path, check=False)
    assert (done.returncode, done.stdout, done.stderr) == (0, "", "")
    assert records()[0]["mutations"] == {"total": 0, "unseen": 0}
