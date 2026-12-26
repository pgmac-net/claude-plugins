"""A command the audit log cuts short is judged as it was before the cut (homelabia#731)."""

from __future__ import annotations

import json
import subprocess
import sys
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
    assert logged["mutations"] == 0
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
    assert records()[1]["mutations"] == 1
    assert reported() == []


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
    assert [record["mutations"] for record in records()] == [0, 1]
    assert reported() == [[unauthorised.CUT_OFF]]


@pytest.mark.parametrize("verdict", [None, "0", False, -1, 0.0, [], {}])
def test_only_a_plain_zero_clears_a_command(verdict):
    """False and 0.0 equal 0 in Python; the hook writes neither."""
    ran(f"{CHANGE}; {FILLER}")
    entries = audit.read_log(INCIDENT)
    entries[0][1]["mutations"] = verdict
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
    assert '"mutations": 1' in text
    path.write_text(text.replace('"mutations": 1', '"mutations": 0'), encoding="utf-8")
    assert audit.verify(audit.read_log(INCIDENT))["chain_intact"] is False


@pytest.mark.parametrize("command", ["ls", CHANGE, "x" * redact.MAX_STRING, None, 7, ["ls"]])
def test_a_command_kept_whole_has_no_verdict(command):
    assert audit_hook.cut_verdict(command) == {}


def test_another_tools_command_field_has_no_verdict():
    payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "mcp__x__y"}
    audit_hook.handle({**payload, "tool_input": {"command": NOTE}})
    assert "mutations" not in records()[0]


def test_a_failure_to_judge_still_leaves_a_record(monkeypatch):
    def fail(_command):
        raise RecursionError

    monkeypatch.setattr(shell_mutations, "count", fail)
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
    assert records()[0]["mutations"] == 0
