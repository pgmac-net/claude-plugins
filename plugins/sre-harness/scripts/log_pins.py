"""Compare an audit log with the hashes pinned in the incident's timeline (ADR 0045)."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

import audit_hook
import committed_logs
import sre_common
import timeline
from sre_common import SiteError


def log_id(entries: list[tuple[str, dict[str, Any]]]) -> str | None:
    return audit_hook.id_of_line(entries[0][0].encode()) if entries else None


def check_anchors(
    state: dict[str, Any],
    entries: list[tuple[str, dict[str, Any]]],
    responders: list[str] | None,
    others: list[committed_logs.CommittedLog] | None = None,
) -> dict[str, Any]:
    """Compare the log with the head hashes pinned in the incident's timeline comments.

    Each machine working an incident keeps its own log, and a pin names the one it was taken from. Only this
    log's own pins can fail it; the rest are counted under 'other_logs' (ADR 0045). 'anchors_by_name' counts the
    pins that name this log outright. A pin from before pins
    named a log must be found in this log or in one of 'others', the incident's committed logs.

    A log whose first record is a genesis record written after a pin cannot hold the records that pin
    names: it is a new chain started later (a re-spool after commit, homelabia#281), not a damaged copy
    of the pinned one. That mismatch is marked 'new_chain' and says so.
    """
    mismatches = []
    checked = by_name = 0
    mine = log_id(entries)
    committed = [log for log in others or [] if log.log_id != mine]
    elsewhere: dict[str, dict[str, Any]] = {}
    started = _chain_start(entries)
    for entry in timeline.fetch(state, responders):
        pin = entry.get("audit_anchor")
        if not pin:
            continue
        count = pin["records"]
        held = count <= len(entries) and hashlib.sha256(entries[count - 1][0].encode()).hexdigest() == pin["head"]
        source = committed_logs.find(committed, count, pin["head"])
        named = pin.get("log") or (source.log_id if source and not held else mine)
        if named != mine:
            other = elsewhere.setdefault(
                named, {"pins": 0, "unmatched": 0, "committed": committed_logs.by_id(committed, named) is not None}
            )
            other["pins"] += 1
            other["unmatched"] += source is None or source.log_id != named
            continue
        checked += 1
        by_name += pin.get("log") == mine
        if held:
            continue
        if count > len(entries):
            problem = f"timeline pinned {count} records; the log has {len(entries)}"
        else:
            problem = f"record {count} is not the one pinned in the timeline"
        if started is not None and started > sre_common.parse_utc(entry["at"]):
            problem = (
                f"a new chain started at {sre_common.iso_utc(started)} ({len(entries)} records), after the timeline "
                f"pinned {count} records at {entry['at']}: this log is not the one that was pinned"
            )
            mismatches.append({"at": entry["at"], "problem": problem, "new_chain": True})
        else:
            mismatches.append({"at": entry["at"], "problem": problem})
    return {
        "anchors_checked": checked,
        "anchors_by_name": by_name,
        "anchor_mismatches": mismatches,
        "other_logs": elsewhere,
    }


def pin_notes(pinned: dict[str, Any] | None) -> list[str]:
    """What a person merging the log should know about its timeline pins, one line each."""
    if pinned is None:
        return ["WARNING: the timeline's pinned hashes were not compared (--offline)."]
    checked = pinned["anchors_checked"]
    notes = [
        f"{checked} timeline pin(s) compared with this log; all match."
        if checked
        else "WARNING: no timeline pin names this log, so nothing outside it confirms what it holds."
    ]
    for name, other in sorted(pinned["other_logs"].items()):
        if not other["committed"]:
            notes.append(
                f"WARNING: {other['pins']} timeline pin(s) name log {name}, which is not committed. Another machine "
                "may still have to commit it. If only one machine worked this incident, a log was replaced."
            )
        elif other["unmatched"]:
            notes.append(
                f"WARNING: {other['unmatched']} timeline pin(s) of log {name} do not match its committed file."
            )
        else:
            notes.append(f"{other['pins']} timeline pin(s) name log {name}, already committed; all match.")
    return notes


def _chain_start(entries: list[tuple[str, dict[str, Any]]]) -> datetime | None:
    """When a log's chain began: its first record's time, if that record is a genesis record."""
    if not entries or entries[0][1].get("prev") != audit_hook.GENESIS:
        return None
    try:
        return sre_common.parse_utc(str(entries[0][1].get("ts")))
    except ValueError:
        return None


def ready(
    state: dict[str, Any],
    entries: list[tuple[str, dict[str, Any]]],
    doc: dict[str, Any],
    others: list[committed_logs.CommittedLog],
) -> dict[str, Any]:
    """Compare one incident's log with its timeline pins; raise if it does not match its own."""
    incident_id = state["id"]
    pinned = check_anchors(state, entries, doc["incident"].get("responders"), others)
    mismatches = pinned["anchor_mismatches"]
    if mismatches and all(item.get("new_chain") for item in mismatches):
        raise SiteError(
            f"{incident_id}: {mismatches[0]['problem']}. This spool began after the pin, so it is not a damaged "
            "copy of the pinned log: that log is usually already committed on the audit repository's default "
            "branch. Not committing this spool. A person can drop it, after that log is checked against "
            "the pins, with "
            f"incident.py gc --incident {incident_id} --discard-spool, or reopen with "
            f"incident.py attach {incident_id} --reopen to continue the committed log"
        )
    if mismatches:
        raise SiteError(
            f"{incident_id}: the log does not match {len(mismatches)} head hash(es) pinned in "
            "the timeline; not committing. Run audit.py verify --check-anchors"
        )
    return pinned
