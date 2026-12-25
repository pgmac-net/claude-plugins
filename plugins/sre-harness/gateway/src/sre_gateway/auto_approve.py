"""The gateway runs a read-only shell command without asking (homelabia#656, ADR 0040).

So does a line of reads that holds a harness script the session may run alone (homelabia#730).

When the agent's own permission rules would ask about a call, the gateway first asks read_only.judge whether
the command only reads. If it does, and the session is an incident, an unattended triage or a question (never
a security triage), the call runs at once. It is never silent:

- the decision is written first: an `auto_approval` record in the incident's audit log. If that write fails,
  nothing is approved and the call goes the usual way (an approval request, or a refusal). A question writes
  it to its own log instead, which like every question-log write is best-effort and reported in status. A
  triage with no record yet has no log to write to; the chat line below is its trace.
- one line says what ran and which rule allowed it, redacted and cut short: in the incident's command thread, or
  in the conversation when that is itself a thread (homelabia#720).

A site turns this off with `chat.auto_approve_reads: false`.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sre_gateway import harness
from sre_gateway.agent import PermissionAnswer
from sre_gateway.approvals import Decision, Recorder
from sre_gateway.carry_on import noted
from sre_gateway.session import SECURITY, TRIAGE

if TYPE_CHECKING:
    from sre_gateway.session import Session

log = logging.getLogger(__name__)

LINE_LIMIT = 200
RAN = "Ran without asking ({rule}): `{command}`"


@dataclass(frozen=True)
class ReadOnlyRules:
    """What the judge needs: the Read deny rules, with their home, and the directory the agent starts in."""

    policy: Any  # harness.tool_policy.Policy
    cwd: Path
    # The rules each kind of session runs under, by name: chat, triage and question. Empty: only reads may run.
    sessions: Mapping[str, Any] = field(default_factory=dict)

    def of(self, session: Session) -> Any | None:
        """The rules this session runs under now."""
        kind = "question" if session.question else "triage" if session.conv.policy == TRIAGE else "chat"
        return self.sessions.get(kind)


def ran_line(command: str, rule: str) -> str:
    """The chat line for one auto-approved call. The command is cut, never the rule."""
    flat = " ".join(command.split())
    if len(flat) > LINE_LIMIT:
        flat = flat[: LINE_LIMIT - 1] + "…"
    return RAN.format(rule=rule, command=flat.replace("`", "'"))


@dataclass
class AutoApprove:
    """Allows a call the judge lets run, once the decision is recorded, and says so in the conversation."""

    # None when the site has switched this off.
    rules: ReadOnlyRules | None
    record: Recorder
    log_question: Callable[..., None]
    # Shows the line, without holding up the command.
    show: Callable[[Session, str], Awaitable[None]]

    async def answer(
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str
    ) -> PermissionAnswer | None:
        """An answer allowing the call if the judge lets it run and it is recorded; None to decide it the usual way."""
        command = tool_input.get("command")
        if self.rules is None or tool != "Bash" or not isinstance(command, str) or session.conv.origin == SECURITY:
            return None
        # This call's own report may have come first; it has not run yet, so it has moved nothing.
        session.shell_moves.discard(tool_use_id)
        verdict = harness.read_only.judge(command, self.rules.policy, session.shell_dir, self.rules.of(session))
        # Until it is refused, the call may run and move the shell: from here on its directory is not known.
        self.note_shell_move(session, tool, tool_input, tool_use_id)
        if not verdict.runs:
            return None
        if not self._recorded(session, tool, tool_input, tool_use_id, verdict.reason):
            return None
        await self.show(session, ran_line(command, verdict.reason))
        return PermissionAnswer(True)

    @staticmethod
    def note_shell_move(session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str) -> None:
        """Note a call that may move the shell, unless it was refused or each of the agent's calls has a new shell."""
        command = tool_input.get("command")
        if tool != "Bash" or not isinstance(command, str) or tool_use_id in session.refused_calls:
            return
        if getattr(session.driver, "fresh_shell", False):
            return
        if harness.read_only.changes_directory(command):
            session.shell_moves.add(tool_use_id)

    def _recorded(  # noqa: PLR0913  pylint: disable=too-many-arguments,too-many-positional-arguments
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str, rule: str
    ) -> bool:
        """Write the decision before the call runs; False if it could not be written."""
        if session.question:
            if session.qlog is None:
                return False
            self.log_question(session, "auto_approved", tool, tool_input, tool_use_id, rule)
            return True
        if not session.conv.incident:
            return True
        with noted(log, session, "could not record an auto-approval", "recording an auto-approval"):
            self.record(Decision.unasked(session.conv.incident, "auto-approved", tool, tool_input, tool_use_id, rule))
            return True
        return False
