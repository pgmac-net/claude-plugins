#!/usr/bin/env python3
"""Audit hook: record every tool call made during an incident.

Runs on PreToolUse (an attempt) and PostToolUse (a completion). It is not
written by the model and the model cannot skip it. It records nothing unless
the session is bound to an incident, and it never blocks a tool call: every
path exits 0 with no output.

Standard library only, so it starts fast and cannot fail for want of a
package. A session is bound to an incident when its tool output carries a
single-use bind token that incident.py wrote to the state directory: the
incident id is read from that file, never from the output.

Each record is one JSON line. Tool output is stored as size and SHA-256 only.
Records are chained: each carries the hash of the line before it.

What this does and does not guarantee: the log, the bind tokens and the
marker that switches capture on are files owned by the same user the agent
runs as. An agent that sets out to evade or rewrite them can. The chain and
the head hashes anchored in timeline comments make accidental damage and
after-the-fact edits visible; they are not a defence against a hostile
process on the same account. Shipping records off-host as they are written
is the control for that, and is not part of this hook.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import signal
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import redact  # noqa: E402  pylint: disable=wrong-import-position

EVENTS = {"PreToolUse": "attempt", "PostToolUse": "complete"}
BIND_TOKEN = re.compile(r'"bind":\s*"([0-9a-f]{32})"')
INCIDENT_ID = re.compile(r"^[a-z][a-z0-9_-]*-\d+$")
TAIL_CHUNK = 65536
GENESIS = "0" * 64
LOG_ID_LENGTH = 12
# The field that says what changes a command made, on the record of one the log cut short.
CUT_VERDICT = "mutations"
# How long judging one may take. The hook itself has 5 seconds.
JUDGING_SECONDS = 1.0


def state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "sre-harness"


def spool_path(incident_id: str) -> Path:
    return state_dir() / "audit" / f"{incident_id}.jsonl"


def bound_incident(session_id: str) -> str | None:
    path = state_dir() / "sessions" / f"{session_id}.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("incident")
    except (OSError, ValueError):
        return None


def bind(session_id: str, incident_id: str) -> None:
    path = state_dir() / "sessions" / f"{session_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"incident": incident_id}) + "\n", encoding="utf-8")


def response_text(response: Any) -> str:
    """Flatten a tool response for hashing and for finding an incident id."""
    return response if isinstance(response, str) else json.dumps(response, sort_keys=True, default=str)


def binding_from(payload: dict[str, Any]) -> str | None:
    """The incident this call opened or attached to, if it did.

    incident.py prints a random single-use token and stores the incident id
    under it. Only a token that names such a file binds, and the id comes from
    the file. Printing an id-shaped string binds nothing.
    """
    if payload.get("hook_event_name") != "PostToolUse" or payload.get("tool_name") != "Bash":
        return None
    match = BIND_TOKEN.search(response_text(payload.get("tool_response")).replace('\\"', '"'))
    if not match:
        return None
    token_file = state_dir() / "binds" / match.group(1)
    try:
        incident_id = token_file.read_text(encoding="utf-8").strip()
        token_file.unlink()
    except OSError:
        return None
    return incident_id if INCIDENT_ID.match(incident_id) else None


def credential_names(incident_id: str) -> list[str]:
    """Environment variable names the site says hold credentials, saved by incident.py."""
    path = state_dir() / "incidents" / f"{incident_id}.json"
    try:
        return list(json.loads(path.read_text(encoding="utf-8")).get("redact_env", []))
    except (OSError, ValueError):
        return []


DEFAULT_AGENT = "claude-code"
AGENT_NAME = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,119}$")


def agent_of(payload: dict[str, Any]) -> tuple[str, str | None]:
    """(agent, model) for a record. Claude Code's hook payload names neither: it is the default agent.

    Another agent's adapter adds 'agent' and 'model' to the payload. A value of
    the wrong shape is recorded as 'unknown' rather than trusted.
    """
    agent = payload.get("agent", DEFAULT_AGENT)
    model = payload.get("model")
    agent = agent if isinstance(agent, str) and AGENT_NAME.match(agent) else "unknown"
    model = model if isinstance(model, str) and MODEL_NAME.match(model) else None
    return agent, model


class _Deadline(BaseException):
    """Not an Exception, and not a TimeoutError, which is an OSError: the code being timed catches those."""


def _too_slow(_signal: int, _frame: Any) -> None:
    raise _Deadline


def _as_logged(change: tuple[tuple[str, ...], ...], env_values: dict[str, str] | None) -> list[list[str]]:
    """A change's words as the log shows them. Split again, because a replacement holds spaces."""
    return [redact.redact_text(" ".join(words), env_values, limit=None).split() for words in change]


def cut_verdict(command: Any, stored: Any, env_values: dict[str, str] | None = None) -> dict[str, Any]:
    """For a command the log cuts short: the changes the whole of it makes, judged before the cut.

    The part that is kept may not parse, may leave a change out, or may show one without its last words
    (homelabia#731). 'total' is how many changes there are, and 'unseen' how many of them the stored text does not
    show word for word. None means it could not be judged, which audit.py verify reports as a change. Only numbers
    are stored, so nothing the cut removed comes back.

    Judging has a deadline: a line built to be slow would otherwise outlast the hook, and leave no record at all.
    """
    if not isinstance(command, str) or len(command) <= redact.MAX_STRING:
        return {}
    before = signal.getsignal(signal.SIGALRM)
    try:
        try:
            signal.signal(signal.SIGALRM, _too_slow)
            signal.setitimer(signal.ITIMER_REAL, JUDGING_SECONDS)
            return {CUT_VERDICT: _judged_before_cut(command, str(stored), env_values)}
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, before)
    except (_Deadline, Exception):  # noqa: BLE001  pylint: disable=broad-exception-caught
        return {CUT_VERDICT: None}  # the record itself must still be written


def _judged_before_cut(command: str, stored: str, env_values: dict[str, str] | None) -> dict[str, int] | None:
    import shell_mutations  # noqa: PLC0415  pylint: disable=import-outside-toplevel

    changes = shell_mutations.changes(command)
    if changes is None:
        return None
    in_sight = [[" ".join(words).split() for words in change] for change in shell_mutations.changes(stored) or []]
    unseen = 0
    # Each change must itself be in sight. A difference in counts is no proof: redaction can alter what a line does.
    for change in changes:
        shown = _as_logged(change, env_values)
        if shown in in_sight:
            in_sight.remove(shown)
        else:
            unseen += 1
    return {"total": len(changes), "unseen": unseen}


def build_record(payload: dict[str, Any], incident_id: str, capture: str = "hook") -> dict[str, Any]:
    """One audit record from a hook payload. Inputs are redacted; output is hashed, not kept."""
    env_values = redact.env_secrets(extra_names=credential_names(incident_id))
    record: dict[str, Any] = {
        "v": 1,
        "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "incident": incident_id,
        "session": payload.get("session_id"),
        "capture": capture,
        "event": EVENTS.get(str(payload.get("hook_event_name")), "unknown"),
        "tool": payload.get("tool_name"),
        "input": redact.redact(payload.get("tool_input") or {}, env_values),
    }
    if record["tool"] == "Bash" and isinstance(payload.get("tool_input"), dict):
        record.update(cut_verdict(payload["tool_input"].get("command"), record["input"].get("command"), env_values))
    record["agent"], model = agent_of(payload)
    if model:
        record["model"] = model
    if isinstance(payload.get("tool_use_id"), str):
        # Ties an attempt to the approval a chat gateway recorded for that one call.
        record["tool_use_id"] = payload["tool_use_id"][:128]
    if record["event"] == "complete":
        response = payload.get("tool_response")
        text = response_text(response)
        record["output"] = {"bytes": len(text.encode()), "sha256": hashlib.sha256(text.encode()).hexdigest()}
        if isinstance(response, dict):
            flags = {key: response[key] for key in ("interrupted", "is_error", "success") if key in response}
            if flags:
                record["outcome"] = flags
    return record


def last_line(handle) -> str:
    """The final line of an open file, read from the end so cost does not grow with the log."""
    handle.seek(0, os.SEEK_END)
    size = handle.tell()
    if size == 0:
        return ""
    data = b""
    position = size
    while position > 0:
        step = min(TAIL_CHUNK, position)
        position -= step
        handle.seek(position)
        data = handle.read(step) + data
        stripped = data.rstrip(b"\n")
        if b"\n" in stripped:
            return stripped.rsplit(b"\n", 1)[1].decode("utf-8")
    return data.rstrip(b"\n").decode("utf-8")


def append(incident_id: str, record: dict[str, Any]) -> None:
    """Append one chained record under an exclusive lock."""
    path = spool_path(incident_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("ab+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        previous = last_line(handle)
        record["prev"] = hashlib.sha256(previous.encode()).hexdigest() if previous else GENESIS
        handle.seek(0, os.SEEK_END)
        handle.write((json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))


def self_report(incident_id: str, event: str, **fields: Any) -> None:
    """Append a record written by a harness script rather than captured from a tool call."""
    append(
        incident_id,
        {
            "v": 1,
            "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "incident": incident_id,
            "capture": "self-reported",
            "event": event,
            **fields,
        },
    )


def capture_needed() -> bool:
    """Whether the 'active' marker must stay: any incident still open, or about to start capturing.

    True if a log is open (no .closed marker), if any incident's state says it is not resolved
    (including one just opened that has no log yet), if a bind token is waiting to be used, or if
    anything cannot be read. Only a clear 'nothing is live' lets the marker go.
    """
    state = state_dir()
    for log in (state / "audit").glob("*.jsonl") if (state / "audit").is_dir() else []:
        if not log.with_suffix(".closed").exists():
            return True
    for info in (state / "incidents").glob("*.json") if (state / "incidents").is_dir() else []:
        try:
            status = json.loads(info.read_text(encoding="utf-8")).get("status", "open")
        except (OSError, ValueError, AttributeError):
            return True
        if status != "resolved":
            return True
    binds = state / "binds"
    return binds.is_dir() and any(binds.iterdir())


def release_active_marker() -> None:
    """Drop the 'active' marker, but only when nothing is live, so capture survives a just-opened incident."""
    if not capture_needed():
        (state_dir() / "active").unlink(missing_ok=True)


def head(incident_id: str) -> tuple[int, str] | None:
    """(record count, hash of the last line) of an incident's log, or None if it has none."""
    path = spool_path(incident_id)
    if not path.is_file():
        return None
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines:
        return None
    return len(lines), hashlib.sha256(lines[-1].encode()).hexdigest()


def id_of_line(first_line: bytes) -> str:
    """A log's id: the start of its first record's hash. Machines working one incident each keep a log (ADR 0045)."""
    return hashlib.sha256(first_line).hexdigest()[:LOG_ID_LENGTH]


def pin(incident_id: str) -> tuple[int, str, str] | None:
    """(record count, hash of the last line, log id) of this machine's log, or None if it has none."""
    current = head(incident_id)
    if current is None:
        return None
    with spool_path(incident_id).open("rb") as handle:
        first = handle.readline().rstrip(b"\n")
    return (*current, id_of_line(first))


def retired_path(incident_id: str) -> Path:
    """The tombstone gc leaves for an incident whose committed log it proved preserved (homelabia#281)."""
    return state_dir() / "retired" / f"{incident_id}.json"


def is_closed(incident_id: str) -> bool:
    """Whether the incident's log is committed: closed by commit, or retired by gc. Nothing more is recorded."""
    return (state_dir() / "audit" / f"{incident_id}.closed").exists() or retired_path(incident_id).exists()


def handle(payload: dict[str, Any]) -> None:
    session_id = str(payload.get("session_id") or "")
    if not session_id or payload.get("hook_event_name") not in EVENTS:
        return
    incident_id = bound_incident(session_id)
    opened = binding_from(payload)
    if opened and opened != incident_id:
        if incident_id and not is_closed(incident_id):
            # Moving a live session to another incident is recorded where it was, so it cannot go unseen.
            append(
                incident_id,
                {
                    "v": 1,
                    "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "incident": incident_id,
                    "session": session_id,
                    "capture": "hook",
                    "event": "rebind",
                    "to": opened,
                },
            )
        bind(session_id, opened)
        incident_id = opened
    if incident_id and not is_closed(incident_id):
        append(incident_id, build_record(payload, incident_id))


def main() -> int:
    """Never raise, never print, never block a tool call."""
    payload: dict[str, Any] = {}
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        handle(payload)
    except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
        try:
            incident_id = bound_incident(str(payload.get("session_id") or ""))
            if incident_id:
                append(
                    incident_id,
                    {
                        "v": 1,
                        "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "incident": incident_id,
                        "session": payload.get("session_id"),
                        "capture": "hook",
                        "event": "capture_error",
                        "tool": payload.get("tool_name"),
                        "error": type(exc).__name__,
                    },
                )
        except Exception:  # noqa: BLE001, S110  pylint: disable=broad-exception-caught
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
