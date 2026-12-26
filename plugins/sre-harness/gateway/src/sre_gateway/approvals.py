"""Approval requests: one per tool call, single-use, expiring, answered only by listed approvers.

The decision is written to the incident's audit log before the agent is
answered. If it cannot be written, the call is refused: an approval that
left no record must not let a command run.
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sre_gateway.agent import PermissionAnswer
from sre_gateway.carry_on import logged, name_of
from sre_gateway.chat import ApprovalView, ChatAdapter, Click, Place, Posted

if TYPE_CHECKING:
    from sre_gateway.command_thread import RequestCopy

log = logging.getLogger(__name__)

SUMMARY_LIMIT = 1500
# A person deciding needs to know what a command is for (homelabia#656): a description shorter than this
# ("run it", "check") says nothing, so the request is refused before it is posted and the agent asks again.
INTENT_MIN = 15
INTENT_REFUSAL = (
    "Refused before asking anyone: say what this command is for and what it changes, in the description, "
    "then ask again. The approver sees the description beside the command."
)
WHY_LIMIT = 300
WITHDRAWN_REFUSAL = "Refused: a responder stopped this turn. Do not retry."
WITHDRAWN = "Withdrawn: a responder stopped the agent. Nothing ran."
CLOSED_REFUSAL = (
    "Refused: the audit log of {incident} is committed and closed, so no approval can be recorded. "
    "Do not retry; a person can run it from a terminal, or start a new incident with /incident."
)


@dataclass(frozen=True)
class Decision:
    """What the broker hands to the audit log."""

    incident: str
    outcome: str
    tool: str
    tool_input: dict[str, Any]
    tool_use_id: str
    approver: str | None
    link: str | None
    reason: str | None = None

    @classmethod
    def unasked(  # noqa: PLR0913, PLR0917  pylint: disable=too-many-arguments,too-many-positional-arguments
        cls, incident: str, outcome: str, tool: str, tool_input: dict[str, Any], tool_use_id: str, reason: str
    ) -> Decision:
        """A decision the session's policy made with no request posted: no approver, no link."""
        return cls(incident, outcome, tool, tool_input, tool_use_id, approver=None, link=None, reason=reason)


Recorder = Callable[[Decision], None]


async def nobody(_channel: str) -> tuple[str, ...]:
    return ()


@dataclass
class _Pending:  # pylint: disable=too-many-instance-attributes
    view: ApprovalView
    incident: str
    tool_input: dict[str, Any]
    tool_use_id: str
    place: Place
    posted: Posted | None = None
    link: str | None = None
    done: asyncio.Future = field(default_factory=lambda: asyncio.get_running_loop().create_future())
    closed: bool = False
    # Set by withdraw alone. A settled 'done' does not say it: a click and an expiry settle it too.
    withdrawn: bool = False
    asked: float = field(default_factory=time.time)
    # The latest outcome its card was given.
    outcome: str | None = None
    # The command thread's copy of the card (homelabia#720).
    copy: RequestCopy | None = None


def describe(tool: str, tool_input: dict[str, Any]) -> tuple[str, str | None]:
    """(what will run, the agent's own description of it) for a request. The caller redacts both.

    The description is the agent's words, not part of what runs, so it is shown apart and marked so.
    """
    if tool == "Bash":
        description = tool_input.get("description")
        return str(tool_input.get("command", "")), str(description) if description else None
    return json.dumps(tool_input, indent=1, sort_keys=True, default=str), None


class ApprovalBroker:
    def __init__(  # noqa: PLR0913  pylint: disable=too-many-arguments
        self,
        chat: ChatAdapter,
        *,
        approvers: frozenset[str],
        ttl_seconds: int,
        record: Recorder,
        scrub: Callable[[str], str],
        closed: Callable[[str], bool] = lambda _incident: False,
        changed: Callable[[], None] = lambda: None,
        mention: Callable[[str], Awaitable[tuple[str, ...]]] = nobody,
        copy: Callable[[Place, ApprovalView, str | None], RequestCopy | None] = lambda _place, _view, _link: None,
    ):
        # Who a request in this channel mentions, and what copies it to the command thread.
        self._mention = mention
        self._copy = copy
        self._closed = closed
        self._changed = changed
        self._chat = chat
        self._approvers = approvers
        self._ttl = ttl_seconds
        self._record = record
        self._scrub = scrub
        self._pending: dict[str, _Pending] = {}

    @property
    def open_requests(self) -> int:
        return sum(1 for pending in self._pending.values() if not pending.closed)

    def waiting_since(self, place: Place) -> float | None:
        """When the open request in this conversation was made, or None when there is none."""
        return min((p.asked for p in self._pending.values() if p.place == place and not p.closed), default=None)

    def withdraw(self, place: Place, reason: str) -> list[_Pending]:
        """Withdraw every unanswered request in this conversation, so that no click can approve it any more.

        It awaits nothing: the agent's answer is settled before anything else runs. That holds for a request
        someone has clicked, too, until the agent has been answered. show_withdrawn then updates the cards.
        """
        found = [p for p in self._pending.values() if p.place == place and not p.done.done()]
        for pending in found:
            pending.closed = pending.withdrawn = True
            pending.done.set_result(PermissionAnswer(False, WITHDRAWN_REFUSAL))
            with logged(log, "could not record a withdrawn request"):
                self._write(pending, "withdrawn", None, reason)
        return found

    async def show_withdrawn(self, withdrawn: list[_Pending]) -> None:
        """Take the buttons off withdrawn requests. One not posted yet is closed by ask, once it is."""
        await asyncio.gather(*(self._close(pending, WITHDRAWN) for pending in withdrawn))

    def unaskable(self, incident: str | None, tool: str, tool_input: dict[str, Any]) -> PermissionAnswer | None:
        """The refusal of a call no approver would be asked about, or None. Changes nothing."""
        if not incident:
            return PermissionAnswer(
                False,
                "Refused: open or attach the incident record first (incident.py open). "
                "Approvals are recorded in its audit log, so none can be given before it exists.",
            )
        if self._closed(incident):
            # Nothing can be written to a committed log, so no approval can count: say so before anyone clicks.
            return PermissionAnswer(False, CLOSED_REFUSAL.format(incident=incident))
        if tool == "Bash" and len(str(tool_input.get("description") or "").strip()) < INTENT_MIN:
            return PermissionAnswer(False, INTENT_REFUSAL)
        summary = self._scrub(describe(tool, tool_input)[0])
        if len(summary) > SUMMARY_LIMIT:
            # An approver must see all of what would run; a cut-off request could hide the part that matters.
            return PermissionAnswer(
                False,
                f"Refused: the call is {len(summary)} characters, too long to show an approver in full "
                f"(limit {SUMMARY_LIMIT}). Split it, or put the steps in a script and run that.",
            )
        return None

    async def ask(  # noqa: PLR0913  pylint: disable=too-many-arguments
        self,
        *,
        incident: str | None,
        place: Place,
        tool: str,
        tool_input: dict[str, Any],
        tool_use_id: str,
        statement_link: str | None,
    ) -> PermissionAnswer:
        """Post a request and wait for an approver, or for it to expire."""
        refusal = self.unaskable(incident, tool, tool_input)
        if refusal is not None:
            if incident and refusal.message == INTENT_REFUSAL:
                self._refuse_unasked(incident, tool, tool_input, tool_use_id, "no statement of intent")
            return refusal
        command, description = describe(tool, tool_input)
        summary = self._scrub(command)
        view = ApprovalView(
            request_id=secrets.token_hex(12),
            tool=tool,
            summary=summary,
            statement_link=statement_link,
            expires_in_seconds=self._ttl,
            description=self._scrub(description)[:300] if description else None,
        )
        pending = _Pending(view, incident, tool_input, tool_use_id, place)
        self._pending[view.request_id] = pending
        self._changed()
        try:
            # Asked for only now, so that a stop during the wait finds the request and withdraws it.
            mention = await self._mention(place.channel)
            if pending.withdrawn:
                self._pending.pop(view.request_id, None)
                self._changed()
                return pending.done.result()
            pending.posted = await self._chat.post_approval(place, view, mention)
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("could not post an approval request")
            pending.closed = True
            self._pending.pop(view.request_id, None)
            self._changed()
            return PermissionAnswer(False, "Refused: the approval request could not be posted to chat.")
        with logged(log, "could not fetch the request's link"):
            pending.link = await self._chat.permalink(pending.posted)
        pending.copy = self._copy(place, view, pending.link)
        if pending.withdrawn:  # while it was being posted
            await self._close(pending, WITHDRAWN)
        elif pending.copy is not None and pending.outcome is not None:  # answered before it had a copy
            pending.copy.close(pending.outcome)
        try:
            return await asyncio.wait_for(asyncio.shield(pending.done), self._ttl)
        except TimeoutError:
            return await self._expire(pending)
        finally:
            self._pending.pop(view.request_id, None)
            self._changed()

    async def _expire(self, pending: _Pending) -> PermissionAnswer:
        if pending.closed:
            # A click won the race; its answer is already on the future.
            return await pending.done
        pending.closed = True
        answer = PermissionAnswer(False, "Refused: the approval request expired with no answer. Ask again in chat.")
        pending.done.set_result(answer)
        with logged(log, "could not record an expiry"):
            self._write(pending, "expired", None, None)
        await self._close(pending, "Expired with no answer. Nothing ran.")
        return answer

    async def on_click(self, click: Click) -> None:
        pending = self._pending.get(click.request_id)
        if pending is None or pending.closed:
            await self._tell(pending, click, "This request is no longer open.")
            return
        if click.user not in self._approvers:
            # The request stays open for a listed approver.
            await self._tell(pending, click, "Only the approvers listed in the site configuration can answer this.")
            return
        # Claimed before any await, so a second click or the expiry cannot also answer it.
        pending.closed = True
        outcome = "approved" if click.action == "approve" else "denied"
        name = await self._name(click.user)
        if pending.withdrawn:
            await self._tell(pending, click, WITHDRAWN)
            return
        try:
            self._write(pending, outcome, click.user, click.reason)
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("could not record a decision")
            why = self._why(exc)
            await self._answer(
                pending,
                f"{name} answered, but the decision could not be recorded ({why}). Refused.",
                PermissionAnswer(False, f"Refused: the approval could not be recorded: {why}"),
            )
            return
        if outcome == "approved":
            await self._answer(pending, f"Approved by {name}.", PermissionAnswer(True))
        else:
            reason = f": {self._scrub(click.reason)[:500]}" if click.reason else ""
            await self._answer(
                pending, f"Denied by {name}{reason}", PermissionAnswer(False, f"Refused by {name}{reason}")
            )

    async def _answer(self, pending: _Pending, shown: str, answer: PermissionAnswer) -> None:
        """Show the decision, then answer the agent, unless the request was withdrawn while it was being shown."""
        await self._close(pending, shown)
        if pending.withdrawn:
            await self._close(pending, WITHDRAWN)
            return
        pending.done.set_result(answer)

    def _why(self, exc: Exception) -> str:
        """Why a decision could not be written, scrubbed and short enough for a card (homelabia#266)."""
        text = self._scrub(str(exc)).strip() or type(exc).__name__
        return text if len(text) <= WHY_LIMIT else text[: WHY_LIMIT - 1] + "…"

    def _write(self, pending: _Pending, outcome: str, approver: str | None, reason: str | None) -> None:
        link = pending.link
        if link is None and pending.posted is not None:
            link = f"{pending.posted.channel}/{pending.posted.ts}"
        self._record(
            Decision(
                incident=pending.incident,
                outcome=outcome,
                tool=pending.view.tool,
                tool_input=pending.tool_input,
                tool_use_id=pending.tool_use_id,
                approver=approver,
                link=link,
                reason=reason,
            )
        )

    def _refuse_unasked(  # noqa: PLR0913  pylint: disable=too-many-arguments,too-many-positional-arguments
        self, incident: str, tool: str, tool_input: dict[str, Any], tool_use_id: str, reason: str
    ) -> None:
        """Record a call refused before any request was posted. A failure is logged: the refusal stands."""
        with logged(log, "could not record a refusal"):
            self._record(Decision.unasked(incident, "refused", tool, tool_input, tool_use_id, reason))

    async def _close(self, pending: _Pending, outcome: str) -> None:
        pending.outcome = outcome
        if pending.copy is not None:
            pending.copy.close(outcome)
        if pending.posted is None:
            return
        with logged(log, "could not update an approval request"):
            await self._chat.close_approval(pending.posted, pending.view, outcome)

    async def _tell(self, pending: _Pending | None, click: Click, text: str) -> None:
        if pending is None:
            log.info("click on unknown or finished request %s", click.request_id)
            return
        with logged(log, "could not answer a click"):
            await self._chat.tell(pending.place, click.user, text)

    async def _name(self, user: str) -> str:
        return await name_of(self._chat, user)
