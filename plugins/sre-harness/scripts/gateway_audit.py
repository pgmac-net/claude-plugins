"""Audit records the chat gateway writes about its own decisions, beside the hook's (homelabia#657).

Not a command: the gateway imports it. A model change is the gateway's choice of how an agent runs, not a tool
call, so it goes in the incident's log as its own event, like a policy change (audit.py).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import audit
import audit_hook
import redact
from sre_common import SiteError

MODEL_CHANGE_CAUSES = ("responder", "failover", "stale")


@dataclass(frozen=True)
class ModelChange:  # pylint: disable=too-many-instance-attributes
    """A chat gateway moving one conversation to another model (ADR 0041).

    'old' and 'new' are model names, None for the gateway default. 'by' names the responder, or is None when
    the gateway moved it itself: on failover, or because the chosen model is no longer allowed. 'old_agent' and
    'new_agent' are set only when the conversation moved to another agent (ADR 0043).
    """

    incident: str
    session: str | None
    old: str | None
    new: str | None
    cause: str
    by: str | None
    reason: str | None = None
    old_agent: str | None = None
    new_agent: str | None = None


def record_model_change(change: ModelChange) -> None:
    """Record that a conversation's model changed, why, and who changed it."""
    if change.cause not in MODEL_CHANGE_CAUSES:
        raise ValueError(f"cause must be one of {MODEL_CHANGE_CAUSES}")
    if (change.cause == "responder") != bool(change.by):
        raise ValueError("a responder's change names them; the gateway's own names no one")
    if audit_hook.is_closed(change.incident):
        raise SiteError(audit.closed_message(change.incident))
    env_values = redact.env_secrets(extra_names=audit_hook.credential_names(change.incident))
    # A provider's error text could echo anything it was sent: redacted like a tool's input.
    reason = redact.redact(change.reason, env_values) if change.reason else None
    record = {"v": 1, "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "event": "model_change"}
    record.update(incident=change.incident, session=change.session, capture="gateway", via="chat")
    record.update({"from": change.old, "to": change.new, "cause": change.cause, "by": change.by, "reason": reason})
    if change.new_agent:
        record.update({"from_agent": change.old_agent, "to_agent": change.new_agent})
    audit_hook.append(change.incident, record)


# What became of a call that was open when a responder stopped the agent. 'unknown': the agent did not end its
# turn when asked, so it was cut off and never said.
STOP_OUTCOMES = ("not-run", "finished", "interrupted", "unknown")


@dataclass(frozen=True)
class StoppedCall:
    """One call that was open when the agent was stopped."""

    tool_use_id: str
    tool: str
    tool_input: dict[str, Any]
    outcome: str


@dataclass(frozen=True)
class StopRecord:
    """A responder stopping the agent's turn (homelabia#721)."""

    incident: str
    session: str | None
    by: str
    # What the agent was doing.
    doing: str
    # The turn was cancelled, because the agent did not end it when asked.
    forced: bool
    calls: tuple[StoppedCall, ...] = ()


def record_stop(stop: StopRecord) -> None:
    """Record who stopped the agent, what it was doing, and what became of each open call."""
    if not stop.by:
        raise ValueError("a stop names the responder")
    if any(call.outcome not in STOP_OUTCOMES for call in stop.calls):
        raise ValueError(f"a call's outcome must be one of {STOP_OUTCOMES}")
    if audit_hook.is_closed(stop.incident):
        raise SiteError(audit.closed_message(stop.incident))
    env_values = redact.env_secrets(extra_names=audit_hook.credential_names(stop.incident))
    record: dict[str, Any] = {"v": 1, "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "event": "stop"}
    record.update(incident=stop.incident, session=stop.session, capture="gateway", via="chat")
    record.update(by=stop.by, doing=stop.doing, forced=stop.forced)
    record["calls"] = [
        {
            "tool_use_id": call.tool_use_id[:128],
            "tool": call.tool,
            "input": redact.redact(call.tool_input, env_values),
            "outcome": call.outcome,
        }
        for call in stop.calls
    ]
    audit_hook.append(stop.incident, record)
