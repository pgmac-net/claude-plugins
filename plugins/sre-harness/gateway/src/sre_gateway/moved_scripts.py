"""The harness scripts can move under a conversation that outlives a release (homelabia#716).

The allow rules and the system prompt always name where the scripts are now, but a resumed agent copies the
commands in its own history. So it is told once when it resumes, and again if it still calls one where it was.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from sre_gateway import harness
from sre_gateway.agent import PermissionAnswer
from sre_gateway.approvals import Decision, Recorder

if TYPE_CHECKING:
    from sre_gateway.session import Session

log = logging.getLogger(__name__)

MOVED = (
    "[gateway] The harness scripts have moved since this conversation last ran. They are in {scripts} now; every "
    "other path to them in this conversation is out of date. Run them as `uv run {scripts}/<script>.py "
    "<arguments>`. If calls by an old path were refused, that refusal was about the path only: run them again "
    "from the new one, and add anything the timeline is missing. The message is:\n\n"
)
REFUSAL = (
    "Refused: there is no script at that path; the harness scripts have moved. This was refused for its path only. "
    "Run the same command again as `uv run {scripts}/{name} <arguments>`, and use that directory from now on."
)
REASON = "a harness script at a path that does not exist"


class MovedScriptsMixin:
    """Mixed into Gateway, which owns the audit recorder and the question log."""

    _record_decision: Recorder

    def _log_question(self, session: Session, event: str, *args: Any) -> None:  # pragma: no cover - Gateway's
        raise NotImplementedError

    @staticmethod
    def note_scripts(session: Session) -> None:
        """Before an agent starts: one with no history knows only the current path."""
        if not session.conv.session_id:
            session.conv.scripts = str(harness.SCRIPTS)

    @staticmethod
    def with_scripts(session: Session, message: str) -> str:
        """The message, with where the scripts are if this conversation last knew them somewhere else."""
        if session.conv.scripts == str(harness.SCRIPTS):
            return message
        return MOVED.format(scripts=harness.SCRIPTS) + message

    def refuse_moved(
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str
    ) -> PermissionAnswer | None:
        """A refusal that gives the right path, for a harness script called where there is none; else None."""
        command = tool_input.get("command")
        name = harness.moved_script(command) if tool == "Bash" and isinstance(command, str) else None
        if name is None:
            return None
        if session.question:
            self._log_question(session, "refused", tool, tool_input, tool_use_id)
        elif session.conv.incident:
            try:
                self._record_decision(
                    Decision.unasked(session.conv.incident, "refused", tool, tool_input, tool_use_id, REASON)
                )
            except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
                log.exception("could not record a refusal")
                session.last_problem = f"recording a refusal failed: {type(exc).__name__}"
        return PermissionAnswer(False, REFUSAL.format(scripts=harness.SCRIPTS, name=name))
