"""Answers each permission request of the agent: refuse it, let it run, or ask a person.

The order is the policy, so all of it is here, first match wins:

0. while a responder is stopping the turn, every request is refused, and so is one just approved;
1. a harness script that has moved is refused, with where it is now;
2. a command that only reads runs at once, recorded and shown (ADR 0040);
3. an unattended triage is refused, with the refusal on the record;
4. a question is refused: it is read-only for life (ADR 0022);
5. anything else is put to an approver.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from sre_gateway.agent import PermissionAnswer
from sre_gateway.approvals import WITHDRAWN_REFUSAL, ApprovalBroker, Decision, Recorder
from sre_gateway.carry_on import link_to, noted
from sre_gateway.notices import QUESTION_REFUSAL, TRIAGE_REFUSAL
from sre_gateway.session import TRIAGE

if TYPE_CHECKING:
    from sre_gateway.auto_approve import AutoApprove
    from sre_gateway.chat import ChatAdapter
    from sre_gateway.indicator import IndicatedChat
    from sre_gateway.moved_scripts import MovedScripts
    from sre_gateway.session import Session

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Permissions:
    chat: ChatAdapter | IndicatedChat
    moved_scripts: MovedScripts
    auto_approve: AutoApprove
    broker: ApprovalBroker
    record: Recorder
    log_question: Callable[..., None]

    async def answer(
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str
    ) -> PermissionAnswer:
        """The answer to one permission request. A refused call never runs, so it cannot have moved the shell."""
        answer = self.moved_scripts.refusal(session, tool, tool_input, tool_use_id)
        if answer is None and session.stopping is None:
            answer = await self._decide(session, tool, tool_input, tool_use_id)
        if answer is None or (answer.allow and session.stopping is not None):
            answer = PermissionAnswer(False, WITHDRAWN_REFUSAL)
        if not answer.allow and tool_use_id:
            session.refused_calls.add(tool_use_id)
            session.shell_moves.discard(tool_use_id)
        return answer

    async def _decide(
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str
    ) -> PermissionAnswer:
        # A read-only command runs at once, recorded and shown, in every session but a security triage (ADR 0040).
        auto = await self.auto_approve.answer(session, tool, tool_input, tool_use_id)
        if auto is not None:
            return auto
        if session.conv.policy == TRIAGE:
            return self._refuse_in_triage(session, tool, tool_input, tool_use_id)
        if session.question:
            # No approval request for a question: it is read-only for life (ADR 0022).
            self.log_question(session, "refused", tool, tool_input, tool_use_id)
            return PermissionAnswer(False, QUESTION_REFUSAL)
        said = None
        if self.broker.unaskable(session.conv.incident, tool, tool_input) is None:
            # Taken before anything is awaited: a message is linked from one request only (homelabia#735). A call
            # refused unasked leaves it for the agent's next try.
            said, session.last_text = session.last_text, None
            session.asks += 1
        link = await link_to(self.chat, said) if said is not None else None
        indicator = session.indicator
        if indicator is not None:
            await indicator.waiting()
        try:
            if session.stopping is not None:  # stopped during the waits above, when there was nothing to withdraw
                return PermissionAnswer(False, WITHDRAWN_REFUSAL)
            return await self.broker.ask(
                incident=session.conv.incident,
                place=session.place,
                tool=tool,
                tool_input=tool_input,
                tool_use_id=tool_use_id,
                statement_link=link,
            )
        finally:
            if indicator is not None:
                await indicator.resumed()

    def _refuse_in_triage(
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str
    ) -> PermissionAnswer:
        """No approval request in an unattended triage: the call is refused, and the refusal is on the record."""
        if session.conv.incident:
            with noted(log, session, "could not record a triage refusal", "recording a refusal"):
                self.record(
                    Decision.unasked(
                        session.conv.incident, "refused", tool, tool_input, tool_use_id, "triage-only session"
                    )
                )
        return PermissionAnswer(False, TRIAGE_REFUSAL)
