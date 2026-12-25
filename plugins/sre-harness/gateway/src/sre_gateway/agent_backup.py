"""A second agent an incident can be moved to: the offer, the move and the takeover (homelabia#668, ADR 0043).

The gateway runs one agent. With a backup configured, a responder can move one open conversation to it: from
the offer posted when the provider fails, or with '/incident model' at any time. The gateway never moves one by
itself. Agents cannot read each other's history, so a move starts cold in both directions: the first message
says so and points at the incident's record. A question always runs on the gateway's own agent.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from sre_gateway import harness
from sre_gateway.agent import DriverFactory, Limit, TurnEnd
from sre_gateway.carry_on import logged
from sre_gateway.chat import Choice, Menu, Place, Posted
from sre_gateway.limit_warnings import AGENT_NAMES
from sre_gateway.models import CLAUDE_ALIASES, MAX_OPTIONS, ModelChoice, reset_text
from sre_gateway.status import code

if TYPE_CHECKING:
    from sre_gateway.chat import ChatAdapter
    from sre_gateway.indicator import IndicatedChat
    from sre_gateway.session import Session

log = logging.getLogger(__name__)

TAKEOVER = (
    "[gateway] You are taking over this conversation part way. Another agent ran it until now, and you have none "
    "of what was said or done in it.{record} Do not repeat a command that changes something before you have checked "
    "whether it was already run and what it did. Approvals given to the other agent do not carry over to you. "
    "The message is:\n\n"
)
RECORD = (
    " It is incident {id}. Before anything else, read its record: `uv run {scripts}/incident.py status "
    "--incident {id}`, then `uv run {scripts}/timeline.py list --incident {id}`, then "
    "`uv run {scripts}/audit.py show --incident {id}` and the audit log it names."
)
# Agents that cannot be asked for their account's limits but report them during a turn.
REPORTS_IN_TURNS = frozenset({"claude-code"})
NO_RECORD = " No incident record was opened yet, so ask in the conversation for anything you are missing."


def agent_name(agent: str) -> str:
    return AGENT_NAMES.get(agent, agent)


@dataclass
class Backup:
    """The agent a conversation can be moved to, and why it cannot be used now, if so."""

    agent: str
    models: ModelChoice
    driver_factory: DriverFactory
    problem: str | None = None
    # What its turns reported of its own account's limits.
    limits: dict[str, Limit] = field(default_factory=dict)

    def state(self) -> str:
        """For '--check' and '/sre status'."""
        return f"{self.models.shown(None)}, {f'unavailable: {self.problem}' if self.problem else 'ready'}"


def backup_models(agent: str, default: str, allowed: tuple[str, ...]) -> ModelChoice:
    """The backup's models: its default first, then those configured, or the CLI's aliases."""
    names = tuple(dict.fromkeys((default, *(allowed or CLAUDE_ALIASES))))
    return ModelChoice(agent, default, names, prefix=f"{agent}/")


@dataclass
class Agents:
    """The gateway's own agent and its backup: which one a conversation runs on, and what each may run."""

    main: str
    driver_factory: DriverFactory
    models: ModelChoice | None = None
    backup: Backup | None = None
    # What the gateway's own agent's turns reported of its account's limits.
    limits: dict[str, Limit] = field(default_factory=dict)

    def agent_of(self, session: Session) -> str:
        """The agent a conversation runs on, or will from its next turn."""
        backup = self.backup
        if backup is None or backup.problem or session.question or session.conv.agent != backup.agent:
            return self.main
        return backup.agent

    def choice_of(self, agent: str) -> ModelChoice | None:
        """The models of one of the gateway's agents."""
        if self.backup is not None and agent == self.backup.agent:
            return self.backup.models
        return self.models

    def limits_of(self, agent: str) -> dict[str, Limit]:
        """What this agent's turns reported of its account's limits."""
        return self.backup.limits if self.backup is not None and agent == self.backup.agent else self.limits

    async def remaining_text(self, agent: str, whose: str = "the account") -> str:
        """The limits of an agent's account: asked for now where that is possible, else as last heard in a turn."""
        choice, heard, subject = self.choice_of(agent), self.limits_of(agent), f"What remains of {whose}'s usage"
        if choice is not None and choice.reads_limits:
            asked = await choice.limits()
            if asked is None:
                return f"{subject}: the limits could not be read just now."
            limits, now = asked, None
            lines = [f"{subject}:"]
        elif heard:
            limits, now = [limit for _kind, limit in sorted(heard.items())], time.time()
            lines = [f"{subject}, as the provider last reported it:"]
        elif agent in REPORTS_IN_TURNS:
            return f"{subject}: not reported since the gateway started."
        else:
            return f"{subject}: the provider does not report it."
        for limit in limits:
            kind = limit.kind.replace("_", " ")
            if now is not None and limit.resets_at and limit.resets_at <= now:
                lines.append(f"- {kind}: has reset since it was last reported")
                continue
            used = "" if limit.utilization is None else f"{limit.utilization:.0%} used, "
            resets = f", resets {reset_text(limit.resets_at)}" if limit.resets_at else ""
            lines.append(f"- {kind}: {used}{limit.status}{resets}")
        return "\n".join(lines)

    def factory_for(self, session: Session) -> DriverFactory:
        if self.backup is not None and self.agent_of(session) == self.backup.agent:
            return self.backup.driver_factory
        return self.driver_factory

    async def resolve_choice(self, session: Session, wanted: str) -> tuple[str, str | None]:
        """(agent, model) for a model someone named; the model is None when it may not be chosen.

        A bare name means one of the agent in use: moving to another agent takes its name, 'claude-code/sonnet'.
        """
        main, backup = self.main, self.backup
        assert self.models is not None  # noqa: S101 - checked by the caller
        if backup is not None and not backup.problem:
            named, sep, _ = wanted.partition("/")
            if named == backup.agent or (self.agent_of(session) == backup.agent and not (sep and named == main)):
                return backup.agent, await backup.models.resolve(wanted)
        return main, await self.models.resolve(wanted)

    async def other_options(self, session: Session) -> tuple[list[str], list[Choice]]:
        """The other agent's part of the model menu: its lines and its choices. Empty without a backup."""
        backup = self.backup
        if backup is None or self.models is None:
            return [], []
        if backup.problem:
            return [f"Backup agent: {code(backup.models.shown(None))} is unavailable: {backup.problem}."], []
        if session.conv.ended and self.agent_of(session) != backup.agent:
            return [], []
        other = self.models if self.agent_of(session) == backup.agent else backup.models
        lines = ["", f"Or move to {agent_name(other.agent)}, which starts without this conversation:"]
        choices = []
        for info in (await other.options())[: MAX_OPTIONS // 2]:
            name = other.shown(info.id)
            lines.append(f"- {code(name)}{(': ' + info.price()) if info.price() else ''}")
            choices.append(Choice(name, name, info.price()))
        return lines, choices


@dataclass(frozen=True)
class Takeover:
    """Offers the backup agent when the provider fails, and tells an agent that has just taken over."""

    chat: ChatAdapter | IndicatedChat
    agents: Agents
    scrub: Callable[[str], str]
    save: Callable[[], None]
    say: Callable[[Place, str], Awaitable[Posted | None]]

    def start_afresh(self, session: Session) -> None:
        """Before an agent starts: drop another agent's session, which this one cannot resume."""
        agent = self.agents.agent_of(session)
        if session.conv.reset_for_agent(agent):
            log.info("session belonged to another agent; starting a fresh %s session", agent)
            session.conv.takeover = self.agents.backup is not None
            self.save()

    def briefed(self, session: Session, message: str) -> str:
        """The message, with what an agent that has just taken over needs to know ahead of it."""
        if not session.conv.takeover:
            return message
        incident = session.conv.incident
        record = RECORD.format(id=incident, scripts=harness.SCRIPTS) if incident else NO_RECORD
        return TAKEOVER.format(record=record) + message

    def send_held(self, session: Session) -> bool:
        """Give the kept messages to the agent now; whether there were any. A stopped agent waits for a person."""
        if not session.held or session.conv.stopped:
            return False
        message = "\n\n".join(session.held)
        session.held.clear()
        session.queue.put_nowait(message)
        return True

    # --- the offer ----------------------------------------------------------------------------

    async def provider_down(self, session: Session, end: TurnEnd, original: str) -> bool:
        """A turn failed and no other model is left. With a backup, keep the message and say how to go on.

        False leaves the failure to the caller: there is no backup, or moving would not help.
        """
        backup, conv = self.agents.backup, session.conv
        if backup is None or not (end.provider_failed or end.model_failed):
            return False
        if self.agents.agent_of(session) != session.driver_agent:
            # Someone moved it while this turn ran: the message goes to the agent it now has.
            session.held.append(original)
            self.send_held(session)
            return True
        if conv.ended or (conv.origin == "security" and not conv.incident):
            return False  # closed, or an urgent security triage not yet begun, which its own source tries again
        if session.driver_agent == backup.agent:
            session.held.append(original)
            await self.say(
                session.place,
                f"{agent_name(backup.agent)} could not answer. The message is kept: send any message here to try "
                f"again, or `/incident model default` to go back to {agent_name(self.agents.main)}.",
            )
            return True
        if backup.problem:
            return False
        session.held.append(original)
        await self._offer_backup(session, backup)
        return True

    async def _offer_backup(self, session: Session, backup: Backup) -> None:
        await self.close_offer(session, "Replaced by the newer offer below.")
        name, main = agent_name(backup.agent), agent_name(self.agents.main)
        text = (
            f"**{main} could not answer.** The message is kept. Any responder can continue this on {name}, which "
            f"runs on another account and starts without this conversation. Or send any message here to try "
            f"{main} again."
        )
        choices = [Choice(backup.models.shown(m.id), backup.models.shown(m.id)) for m in await backup.models.options()]
        default = backup.models.shown(None)
        button = Choice(default, f"Continue on {name} ({backup.models.default})")
        menu = Menu(self.scrub(text), "Or choose a model", session.conv.key, tuple(choices), button)
        try:
            posted = await self.chat.post_offer(session.place, menu)
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.warning("could not post the offer of the backup agent", exc_info=True)
            named = f"{session.conv.incident or session.sid} " if session.conv.thread else ""
            await self.say(session.place, f"{text}\n\nTo move it: `/incident model {named}{default}`.")
            return
        session.conv.offer = [posted.channel, posted.ts]
        self.save()

    async def close_offer(self, session: Session, outcome: str) -> None:
        """Replace the open offer with what became of it. A button left behind is still checked when clicked."""
        if not session.conv.offer:
            return
        channel, ts = session.conv.offer
        session.conv.offer = []
        self.save()
        with logged(log, "could not close the offer of the backup agent", logging.WARNING):
            await self.chat.update(Posted(channel, ts), self.scrub(outcome))

    async def answered(self, session: Session) -> None:
        """A turn worked: the agent has taken over, and an offer to leave it is out of date."""
        session.conv.takeover = False
        session.conv.scripts = str(harness.SCRIPTS)
        self.save()
        if session.conv.offer:
            await self.close_offer(session, f"{agent_name(session.driver_agent)} answered again.")
