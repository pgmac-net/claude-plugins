"""Audit records the chat gateway writes about its own decisions, beside the hook's (homelabia#657).

Not a command: the gateway imports it. A model change is the gateway's choice of how an agent runs, not a tool
call, so it goes in the incident's log as its own event, like a policy change (audit.py).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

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
