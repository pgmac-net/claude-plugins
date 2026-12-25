"""The gateway runs a read-only shell command without asking (homelabia#656, ADR 0040).

When the agent's own permission rules would ask about a call, the gateway first asks read_only.judge whether
the command only reads. If it does, and the session is an incident, an unattended triage or a question (never
a security triage), the call runs at once. It is never silent:

- the decision is written first: an `auto_approval` record in the incident's audit log. If that write fails,
  nothing is approved and the call goes the usual way (an approval request, or a refusal). A question writes
  it to its own log instead, which like every question-log write is best-effort and reported in status. A
  triage with no record yet has no log to write to; the chat line below is its trace.
- one line in the conversation says what ran and which rule allowed it, redacted and cut short.

A site turns this off with `chat.auto_approve_reads: false`.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sre_gateway import harness
from sre_gateway.agent import PermissionAnswer
from sre_gateway.approvals import Decision, Recorder
from sre_gateway.security import SECURITY

if TYPE_CHECKING:
    from sre_gateway.chat import Place, Posted
    from sre_gateway.session import Session, Settings

log = logging.getLogger(__name__)

LINE_LIMIT = 200
RAN = "Ran without asking ({rule}): `{command}`"


@dataclass(frozen=True)
class ReadOnlyRules:
    """What the judge needs: the Read deny rules, with their home, and the directory the agent starts in."""

    policy: Any  # harness.tool_policy.Policy
    cwd: Path


def ran_line(command: str, rule: str) -> str:
    """The chat line for one auto-approved call. The command is cut, never the rule."""
    flat = " ".join(command.split())
    if len(flat) > LINE_LIMIT:
        flat = flat[: LINE_LIMIT - 1] + "…"
    return RAN.format(rule=rule, command=flat.replace("`", "'"))


class AutoApproveMixin:
    """Mixed into Gateway, which owns the settings, the audit recorder and the chat."""

    settings: Settings
    _record_decision: Recorder

    async def _say(self, place: Place, text: str) -> Posted | None:  # pragma: no cover - Gateway's
        raise NotImplementedError

    def _log_question(self, session: Session, event: str, *args: Any) -> None:  # pragma: no cover - Gateway's
        raise NotImplementedError

    def refuse_moved(
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str
    ) -> PermissionAnswer | None:  # pragma: no cover - MovedScriptsMixin's
        raise NotImplementedError

    async def _decide(
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str
    ) -> PermissionAnswer:  # pragma: no cover - Gateway's
        raise NotImplementedError

    async def _ask(self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str) -> PermissionAnswer:
        """The answer to one permission request. A refused call never runs, so it cannot have moved the shell."""
        answer = self.refuse_moved(session, tool, tool_input, tool_use_id)
        if answer is None:
            answer = await self._decide(session, tool, tool_input, tool_use_id)
        if not answer.allow and tool_use_id:
            session.refused_calls.add(tool_use_id)
            session.shell_moves.discard(tool_use_id)
        return answer

    async def _auto_approve(
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str
    ) -> PermissionAnswer | None:
        """An answer allowing the call if it only reads and is recorded; None to decide it the usual way."""
        rules: ReadOnlyRules | None = self.settings.read_only
        command = tool_input.get("command")
        if rules is None or tool != "Bash" or not isinstance(command, str) or session.conv.origin == SECURITY:
            return None
        # This call's own report may have come first; it has not run yet, so it has moved nothing.
        session.shell_moves.discard(tool_use_id)
        verdict = harness.read_only.judge(command, rules.policy, session.shell_dir)
        # Until it is refused, the call may run and move the shell: from here on its directory is not known.
        self._note_shell_move(session, tool, tool_input, tool_use_id)
        if not verdict.read_only:
            return None
        if not self._record_auto_approval(session, tool, tool_input, tool_use_id, verdict.reason):
            return None
        await self._say(session.place, ran_line(command, verdict.reason))
        return PermissionAnswer(True)

    @staticmethod
    def _note_shell_move(session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str) -> None:
        """Note a call that may move the shell, unless it was refused or each of the agent's calls has a new shell."""
        command = tool_input.get("command")
        if tool != "Bash" or not isinstance(command, str) or tool_use_id in session.refused_calls:
            return
        if getattr(session.driver, "fresh_shell", False):
            return
        if harness.read_only.changes_directory(command):
            session.shell_moves.add(tool_use_id)

    def _record_auto_approval(  # noqa: PLR0913  pylint: disable=too-many-arguments,too-many-positional-arguments
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str, rule: str
    ) -> bool:
        """Write the decision before the call runs; False if it could not be written."""
        if session.question:
            if session.qlog is None:
                return False
            self._log_question(session, "auto_approved", tool, tool_input, tool_use_id, rule)
            return True
        if not session.conv.incident:
            return True
        try:
            self._record_decision(
                Decision.unasked(session.conv.incident, "auto-approved", tool, tool_input, tool_use_id, rule)
            )
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("could not record an auto-approval")
            session.last_problem = f"recording an auto-approval failed: {type(exc).__name__}"
            return False
        return True
