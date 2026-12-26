"""Which changes in an incident's audit log had no recorded approval, for audit.py verify.

shell_mutations finds the changes in a command. This module pairs them with the approvals in the log.
"""

from __future__ import annotations

import contextlib
import json
import shlex
from dataclasses import dataclass
from typing import Any

import shell_mutations
from audit_hook import CUT_VERDICT

CUT_OFF = "(a change in the part of this command that the log cut off)"


def _readings(command: str, argv: Any = None) -> set[tuple[str, ...]]:
    """The argv an approval's command text can mean: as shell words, as plain words, and as recorded."""
    found = {tuple(command.split())}
    with contextlib.suppress(ValueError):
        found.add(tuple(shlex.split(command)))
    if isinstance(argv, list) and all(isinstance(word, str) for word in argv):
        found.add(tuple(argv))
    return {reading for reading in found if reading}


@dataclass
class _Approval:
    command: str
    readings: set[tuple[str, ...]]
    used: bool = False


class _Credit:
    """Approvals not yet spent, in the order they were recorded."""

    def __init__(self) -> None:
        self.approvals: list[_Approval] = []

    def add(self, record: dict[str, Any]) -> None:
        command = str(record["command"])
        self.approvals.append(_Approval(command, _readings(command, record.get("argv"))))

    def spend_whole(self, command: str) -> bool:
        """Spend an approval written for this exact command line."""
        return self._spend(lambda approval: approval.command == command)

    def spend(self, candidates: set[tuple[str, ...]]) -> bool:
        """Spend an approval for any of these simple commands."""
        return self._spend(lambda approval: bool(approval.readings & candidates))

    def _spend(self, matches: Any) -> bool:
        for approval in self.approvals:
            if not approval.used and matches(approval):
                approval.used = True
                return True
        return False


def judged_calls(entries: list[tuple[str, dict[str, Any]]]) -> set[int]:
    """The record that stands for each captured tool call: its attempt, or its completion where it has none.

    The hook binds a session when its attach call completes, so that call has no attempt. What else it did
    would otherwise never be looked at (homelabia#732).
    """
    waiting: dict[tuple[Any, ...], int] = {}
    judged = set()
    for index, (_line, record) in enumerate(entries):
        event = record.get("event")
        if event not in ("attempt", "complete"):
            continue
        key = (record.get("session"), record.get("tool"), json.dumps(record.get("input"), sort_keys=True))
        if event == "attempt":
            waiting[key] = waiting.get(key, 0) + 1
            judged.add(index)
        elif waiting.get(key):
            waiting[key] -= 1
        else:
            judged.add(index)
    return judged


def _call_windows(entries: list[tuple[str, dict[str, Any]]]) -> dict[int, list[int]]:
    """For each hook-captured Bash attempt, the self-reported approvals logged before it completed.

    The hook writes a call's attempt before the call runs and its completion after, so an
    approval that audit.py recorded from inside that call sits between the two.
    """
    open_calls: dict[tuple[Any, ...], list[int]] = {}
    inside: dict[int, list[int]] = {}
    finished: dict[int, list[int]] = {}
    for index, (_line, record) in enumerate(entries):
        event = record.get("event")
        if record.get("capture") == "hook" and record.get("tool") == "Bash" and event in ("attempt", "complete"):
            key = (record.get("session"), json.dumps(record.get("input"), sort_keys=True))
            if event == "attempt":
                open_calls.setdefault(key, []).append(index)
                inside[index] = []
            elif open_calls.get(key):
                attempt = open_calls[key].pop(0)
                finished[attempt] = inside.pop(attempt)
        elif event == "approval" and record.get("via") != "chat" and record.get("command"):
            for approvals in inside.values():
                approvals.append(index)
    # A call that never completed has no window: an approval after its attempt cannot be shown to precede its run.
    return {attempt: approvals for attempt, approvals in finished.items() if approvals}


def mutations(entries: list[tuple[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    """Mutating simple commands that ran with no recorded approval for that command.

    An approval authorises one run of its command, and must come before it: in an earlier
    call, or earlier in the same call (audit.py record, then the command). It is matched per
    simple command on its words, so shell quoting does not matter, and the words must be
    the same: an extra flag is a different command. An approval for a whole command line
    covers every simple command in it. Tier 2 actions do not appear here: autonomy.py
    executes them itself and records them, so a pre-approved command typed into a shell
    instead is, correctly, reported. Commands are compared as recorded, that is, after
    redaction on both sides.
    """
    # A chat approval names the one tool call it allowed. The hook records that call's
    # attempt before the permission check runs, so the approval can follow its attempt.
    # Credit needs the same call and the same input, both as redacted.
    approved_calls = {
        record["tool_use_id"]: json.dumps(record.get("input"), sort_keys=True)
        for _line, record in entries
        if record.get("event") == "approval" and record.get("via") == "chat" and record.get("tool_use_id")
    }
    windows = _call_windows(entries)
    judged = judged_calls(entries)
    claimed: set[int] = set()
    credit = _Credit()
    found = []
    for index, (_line, record) in enumerate(entries):
        event = record.get("event")
        if index in claimed or (event == "approval" and record.get("via") == "chat"):
            continue
        approved_input = approved_calls.get(record.get("tool_use_id"))
        if index in judged and approved_input == json.dumps(record.get("input"), sort_keys=True):
            continue
        if event == "approval" and record.get("command"):
            credit.add(record)
            continue
        if record.get("tool") == "Bash" and index in judged:
            command = str((record.get("input") or {}).get("command", ""))
        elif event == "command":
            command = str(record.get("command", ""))
        else:
            continue
        window = [number for number in windows.get(index, []) if number not in claimed]
        unpaired = _unpaired(command, credit, (entries, window, claimed), record)
        if unpaired:
            found.append(
                {"ts": record["ts"], "command": command, "capture": record.get("capture"), "segments": unpaired}
            )
    return found


def _is_zero(number: Any) -> bool:
    """Whether a stored count is a plain zero. False and 0.0 equal 0 too, and the hook writes neither."""
    return number == 0 and isinstance(number, int) and not isinstance(number, bool)


def _unpaired(
    command: str,
    credit: _Credit,
    call: tuple[list[tuple[str, dict[str, Any]]], list[int], set[int]],
    record: dict[str, Any],
) -> list[str]:
    """The mutating simple commands of one call that no approval covers, spending the approvals that cover the rest.

    The record of a command the log cut short says how many changes the whole of it makes and how many of those are
    not in sight, or None if that could not be told (audit_hook.cut_verdict, homelabia#731). An older record says
    nothing: what is left is judged.
    """
    entries, window, claimed = call
    if not command.strip() or credit.spend_whole(command):
        return []
    cut = CUT_VERDICT in record
    verdict = record.get(CUT_VERDICT)
    total, unseen = (verdict.get("total"), verdict.get("unseen")) if isinstance(verdict, dict) else (None, None)
    if _is_zero(total):
        return []
    found = None if len(command) > shell_mutations.MAX_CLASSIFY else shell_mutations.units(command)
    if found is None:
        # Too long or unparsable: judged by its whole text, and only an approval of that text covers it.
        return [command] if cut or shell_mutations.is_mutation(command) else []
    local = _Credit()
    unpaired: list[str] = []
    for unit in found:
        records_approval, literal = shell_mutations.approval_call(unit.argv)
        if records_approval and window:
            # The approval this segment wrote: the one naming its literal command, else the next in order.
            number = next((n for n in window if entries[n][1].get("command") == literal), window[0])
            window.remove(number)
            claimed.add(number)
            local.add(entries[number][1])
            continue
        for hit in unit.hits:
            candidates = {hit, unit.argv}
            if not (local.spend(candidates) or credit.spend(candidates)):
                unpaired.append(shlex.join(hit))
    if cut and not _is_zero(unseen):
        unpaired.append(CUT_OFF)
    # An approval recorded in this call and not used by it stands for a later call, like any other.
    credit.approvals.extend(approval for approval in local.approvals if not approval.used)
    return unpaired
