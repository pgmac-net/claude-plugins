"""Each incident's model: '/incident model', '/incident usage', the picker, and failover (homelabia#657, ADR 0041).

The gateway runs one agent; a conversation may run it on another model than the gateway's default. A choice
is the conversation's own, kept on its record, and takes effect from its agent's next turn: a working agent is
never interrupted. When a turn fails because of its model, not the account, the conversation moves to the next
fallback model and the message is sent again. A question always runs on the default.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from sre_gateway import harness
from sre_gateway.agent import Limit, TurnEnd
from sre_gateway.agent_backup import Agents, Takeover, agent_name
from sre_gateway.carry_on import logged, noted
from sre_gateway.chat import Choice, Command, Menu, Pick, Place
from sre_gateway.models import DEFAULT_WORD, MAX_OPTIONS, ModelChoice, ModelInfo, add_usage, reset_text
from sre_gateway.status import code

if TYPE_CHECKING:
    from sre_gateway.chat import ChatAdapter, Posted
    from sre_gateway.indicator import IndicatedChat
    from sre_gateway.moved_scripts import MovedScripts
    from sre_gateway.session import Session

log = logging.getLogger(__name__)

ModelChange = harness.gateway_audit.ModelChange
ModelRecorder = Callable[[ModelChange], None]

RESPONDERS_ONLY = "Only listed responders can see or change an incident's model."
NOT_HERE = (
    "This channel is not an incident's. Name one: `/incident model <id> [<model>]` or `/incident usage <id>`, "
    "with an id `/sre status` shows."
)
QUESTION_MODEL = "A question always runs on the gateway's default model."
NO_CHOICE = "This gateway has no model choice configured."
REASON_CHARS = 200
RETRY_PREFIX = (
    "[gateway] The model you were running on failed during this message, so you now run on another. "
    "Carry on from where you were. The message was:\n\n"
)


@dataclass(frozen=True)
class ChosenModels:
    """The model each conversation runs on, each change to it, and what its turns used."""

    agents: Agents
    record: ModelRecorder | None
    save: Callable[[], None]
    say: Callable[[Place, str], Awaitable[Posted | None]]
    # Stops a conversation's agent; the next message starts it again.
    park: Callable[[Session], Awaitable[None]]

    def of(self, session: Session) -> str | None:
        """The conversation's chosen model, None for the default. A question never has one."""
        conv = session.conv
        if session.question or not conv.model or conv.model_agent != self.agents.agent_of(session):
            return None
        return conv.model

    def shown(self, session: Session) -> str:
        """The model a conversation's agent runs on, or will run on from its next turn, named for people."""
        choice = self.agents.choice_of(self.agents.agent_of(session))
        return "" if choice is None else choice.shown(self.of(session))

    async def for_start(self, session: Session) -> str | None:
        """The model to start this conversation's agent on: its choice, unless that may no longer run."""
        conv = session.conv
        if not conv.model or session.question:
            return None
        agent = self.agents.agent_of(session)
        choice = self.agents.choice_of(agent)
        stale = conv.model_agent != agent or (choice is not None and not choice.still_allowed(conv.model))
        if not stale:
            return conv.model
        old = conv.model
        await self.set(session, None, "stale", None, None)
        await self.say(
            session.place,
            f"The model chosen for this conversation ({old}) is no longer allowed here; "
            f"it runs on the default ({self.shown(session)}) from now.",
        )
        return self.of(session)

    async def apply_pending(self, session: Session) -> None:
        """Between turns: stop an agent that is not the one, or not on the model, now chosen; the next start is."""
        if session.driver is None or session.busy:
            return
        if (session.driver_agent, session.driver_model) != (self.agents.agent_of(session), self.of(session)):
            log.info("conversation %s moves to another model", session.conv.incident or session.sid)
            await self.park(session)

    async def set(  # noqa: PLR0913, PLR0917  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        session: Session,
        model: str | None,
        cause: str,
        by: str | None,
        reason: str | None,
        agent: str | None = None,
    ) -> None:
        """Record a conversation's new model (None: the default) and, for an incident, write it to its audit log.

        'agent' moves it to that agent too (ADR 0043). On the backup agent the model is always kept by name.
        """
        conv, main = session.conv, self.agents.main
        before, agent = conv.agent or main, agent or self.agents.agent_of(session)
        old = conv.model if before != self.agents.agent_of(session) else self.of(session)
        default = getattr(self.agents.choice_of(agent), "default", None)
        if agent == main:
            new = None if model == default else model
        else:
            new = model or default
        conv.model, conv.model_agent = new, (agent if new else None)
        conv.agent = "" if agent == main else agent
        agents = (before, agent) if before != agent else (None, None)
        self.save()
        if conv.incident and self.record is not None:
            with noted(log, session, "could not record the model change", "recording the model change"):
                self.record(ModelChange(conv.incident, conv.session_id, old, new, cause, by, reason, *agents))

    def note_usage(self, session: Session, end: TurnEnd) -> None:
        """Add a turn's tokens and cost to its conversation, under the model it ran on."""
        session.last_end = end
        choice = self.agents.choice_of(session.driver_agent)
        name = choice.shown(session.driver_model) if choice else (session.driver_model or DEFAULT_WORD)
        add_usage(session.conv.usage, name, end.tokens_in, end.tokens_out, end.cost_usd)

    def note_limit(self, event: Limit, session: Session | None = None) -> None:
        """Keep what a turn reported of its account's limits. No session: work of the gateway's own agent."""
        self.agents.limits_of(session.driver_agent if session else self.agents.main)[event.kind] = event


@dataclass(frozen=True)
class Failover:
    """Runs a turn, and when its model fails, runs it again on the next one."""

    agents: Agents
    chosen: ChosenModels
    takeover: Takeover
    moved_scripts: MovedScripts
    say: Callable[[Place, str], Awaitable[Posted | None]]
    run_turn: Callable[[Session, str], Awaitable[None]]
    # Starts a conversation's agent; whether it did.
    start: Callable[[Session], Awaitable[bool]]

    async def turn(self, session: Session, message: str) -> None:
        """Run one turn; when its model failed, move to the next fallback model and send the message again.

        With no model left, or when the whole provider failed, the backup agent is offered (ADR 0043).
        """
        tried: set[str] = set()
        original = message
        while True:
            session.last_end = None
            await self.run_turn(session, self.moved_scripts.told(session, self.takeover.briefed(session, message)))
            end = session.last_end
            if end is not None and not end.error:
                await self.takeover.answered(session)
            if end is None or self.agents.models is None or session.question:
                return
            # Failover is the gateway's own agent's, and not for a conversation moved while its turn ran.
            if not end.model_failed or {session.driver_agent, self.agents.agent_of(session)} != {self.agents.main}:
                await self.takeover.provider_down(session, end, original)
                return
            failed = session.driver_model or self.agents.models.default or ""
            tried.add(failed)
            following = self.agents.models.next_fallback(session.driver_model, tried)
            if following is None:
                if not await self.takeover.provider_down(session, end, original) and self.agents.models.fallbacks:
                    session.held.append(original)
                    await self.say(
                        session.place,
                        "Every fallback model failed too. The message is kept: send any message here and it goes "
                        "to the agent first.",
                    )
                return
            reason = (end.error or "")[:REASON_CHARS]
            await self.chosen.set(session, following, "failover", None, reason)
            shown = self.agents.models.shown
            await self.say(
                session.place,
                f"{shown(failed or None)} failed ({reason}); switched to {shown(following)} "
                "and sending the message again. `/incident model` switches back.",
            )
            await self.chosen.park(session)
            if not await self.start(session):
                session.held.append(original)
                return
            message = RETRY_PREFIX + original


@dataclass(frozen=True)
class ModelCommands:  # pylint: disable=too-many-instance-attributes
    """'/incident model' and '/incident usage', the menu, and the switch a responder makes with them."""

    chat: ChatAdapter | IndicatedChat
    sessions: Mapping[str, Session]
    responders: Collection[str]
    agents: Agents
    chosen: ChosenModels
    takeover: Takeover
    scrub: Callable[[str], str]
    say: Callable[[Place, str], Awaitable[Posted | None]]
    # A person's name in the chat.
    name: Callable[[str], Awaitable[str]]
    # Answers a command so that only the asker sees it.
    answer: Callable[[Command, str], Awaitable[None]]

    async def command(self, command: Command, text: str) -> bool:
        """'/incident model …' and '/incident usage …': whether this command was one, and if so, answer it."""
        words = text.split()
        if command.name != "incident" or not words or words[0].lower() not in ("model", "usage"):
            return False
        verb, rest = words[0].lower(), words[1:]
        here = self._channel_session(command.channel)
        session, wanted, problem = self._target(verb, rest, here)
        if session is None and problem is None:
            return False  # more words than the command takes: it is an incident's description
        if command.user not in self.responders:
            await self.answer(command, RESPONDERS_ONLY)
        elif problem is not None:
            await self.answer(command, problem)
        elif verb == "usage":
            await self.answer(command, await self.usage_text(session))
        elif session.question:
            await self.answer(command, QUESTION_MODEL)
        elif self.agents.models is None:
            await self.answer(command, NO_CHOICE)
        elif wanted is None:
            await self._offer(command, session, None)
        else:
            await self._answer_switch(
                command.user, session, wanted, command.answer, lambda: self._offer(command, session, wanted)
            )
        return True

    def _target(  # noqa: PLR0911  # pylint: disable=too-many-return-statements
        self, verb: str, rest: list[str], here: Session | None
    ) -> tuple[Session | None, str | None, str | None]:
        """(session, the model named, a problem to answer). No session and no problem: not this command."""
        if not rest:
            return (here, None, None) if here else (None, None, NOT_HERE)
        by_id = self._session_by_id(rest[0])
        if verb == "usage":
            if len(rest) > 1:
                return None, None, None
            return (by_id, None, None) if by_id else (None, None, f"No conversation has the id {code(rest[0][:80])}.")
        if len(rest) == 1:
            if here is not None:
                return here, rest[0], None  # in an incident's channel, one word is always a model
            return (by_id, None, None) if by_id else (None, None, f"No conversation has the id {code(rest[0][:80])}.")
        if len(rest) == 2 and by_id is not None:
            return by_id, rest[1], None
        return None, None, None

    def _channel_session(self, channel: str) -> Session | None:
        for session in self.sessions.values():
            conv = session.conv
            if not conv.archived and conv.channel == channel and conv.thread is None and not session.question:
                return session
        return None

    def _session_by_id(self, wanted: str) -> Session | None:
        wanted = wanted.lower()
        for session in self.sessions.values():
            if session.conv.archived:
                continue
            if wanted in (session.sid.lower(), (session.conv.incident or "").lower()):
                return session
        return None

    async def _offer(self, command: Command, session: Session, refused: str | None) -> None:
        menu = await self._menu(session, refused)
        if command.choose is not None:
            with logged(log, "could not offer the model menu", logging.WARNING):
                await command.choose(menu)
                return
        await self.answer(command, menu.text)

    async def _menu(self, session: Session, refused: str | None) -> Menu:
        choice = self.agents.choice_of(self.agents.agent_of(session))
        assert choice is not None  # noqa: S101 - checked by the caller
        other_lines, other_choices = await self.agents.other_options(session)
        options = (await choice.options())[: MAX_OPTIONS - len(other_choices)]
        lines = []
        if refused is not None:
            allowed = "the allow-list" if choice.allowed else "the models the provider offers"
            lines.append(f"{code(refused[:80])} is not one of {allowed}.")
        lines.append(f"**Model of {session.conv.incident or session.sid}**: {code(self.chosen.shown(session))}")
        if session.busy:
            lines.append("Its agent is working: a change applies from its next turn.")
        if choice.fallbacks:
            lines.append(f"Failover order: {', '.join(code(m) for m in choice.fallbacks)}")
        lines.append("")
        lines.append("Choose below, or `/incident model <model>` (`default` goes back to the default):")
        own_lines, own_choices = self._own_options(session, choice, options)
        text = "\n".join([*lines, *own_lines, *other_lines])
        return Menu(self.scrub(text), "Choose a model", session.conv.key, (*own_choices, *other_choices))

    def _own_options(
        self, session: Session, choice: ModelChoice, options: list[ModelInfo]
    ) -> tuple[list[str], list[Choice]]:
        """The menu's lines and choices for the models of the agent in use."""
        main = self.agents.agent_of(session) == self.agents.main
        current = self.chosen.of(session) or choice.default
        lines, choices = [], []
        for info in options:
            # On the backup agent every name carries its agent, and 'default' is the gateway's, not this agent's.
            name = info.id if main else choice.shown(info.id)
            marks = self._marks(info, current) if main else "(current)" if info.id == current else ""
            lines.append(
                f"- {code(name)}{(' ' + marks) if marks else ''}{(': ' + info.price()) if info.price() else ''}"
            )
            choices.append(Choice(name, f"{name}{(' ' + marks) if marks else ''}", info.price()))
        if not options:
            lines.append("- (the provider's list could not be read)")
        return lines, choices

    def _marks(self, info: ModelInfo, current: str | None) -> str:
        assert self.agents.models is not None  # noqa: S101 - checked by the caller
        marks = []
        if info.id == current:
            marks.append("current")
        if info.id == self.agents.models.default:
            marks.append("default")
        if info.id in self.agents.models.fallbacks:
            marks.append("fallback")
        return f"({', '.join(marks)})" if marks else ""

    async def _answer_switch(  # pylint: disable=too-many-arguments
        self,
        user: str,
        session: Session,
        wanted: str,
        answer: Callable[[str], Awaitable[None]] | None,
        offer: Callable[[], Awaitable[None]],
    ) -> None:
        assert self.agents.models is not None  # noqa: S101 - checked by the caller
        if wanted.lower() == DEFAULT_WORD:
            agent, model = self.agents.main, self.agents.models.default
        else:
            agent, model = await self.agents.resolve_choice(session, wanted)
        if model is None:
            await offer()
            return
        reply = await self._switch_by(user, session, agent, model)
        if answer is not None:
            with logged(log, "could not answer a model change directly", logging.WARNING):
                await answer(reply)
                return
        await self.chat.tell(Place(session.conv.channel, session.conv.thread), user, reply)

    async def _move(self, user: str, session: Session, agent: str, model: str) -> str:
        """A responder moves a conversation to the gateway's other agent; the reply for them."""
        label, conv = session.conv.incident or session.sid, session.conv
        if conv.ended and agent != self.agents.main:
            return f"{label} is closed, so it stays on {agent_name(self.agents.main)}."
        old, name = self.chosen.shown(session), await self.name(user)
        await self.chosen.set(session, model, "responder", f"{name} ({user})", None, agent)
        new = self.chosen.shown(session)
        await self.takeover.close_offer(session, f"{name} moved this to {new}.")
        later = " It moves when the agent's turn ends." if session.busy else ""
        if conv.session_agent == agent:
            start = "It picks up its own conversation again."  # the other agent never started
        elif conv.incident:
            start = "The agent starts without the conversation so far and catches up from the incident's record."
        else:
            start = "The agent starts without the conversation so far."
        await self.say(session.place, f"{name} moved this from {old} to {new}. {start}{later}")
        await self.chosen.apply_pending(session)
        kept = " The kept message goes to it now." if self.takeover.send_held(session) else ""
        return f"{label} now runs on {code(new)}. {start}{later}{kept}"

    async def _switch_by(self, user: str, session: Session, agent: str, model: str) -> str:
        """A responder's switch: recorded, said in the conversation, and the reply for them."""
        if agent != self.agents.agent_of(session):
            return await self._move(user, session, agent, model)
        choice = self.agents.choice_of(agent)
        assert choice is not None  # noqa: S101 - checked by the caller
        shown = choice.shown(model)
        if model == (self.chosen.of(session) or choice.default):
            return f"{session.conv.incident or session.sid} already runs on {code(shown)}."
        name = await self.name(user)
        await self.chosen.set(session, model, "responder", f"{name} ({user})", None)
        later = " It applies from the agent's next turn." if session.busy else ""
        await self.say(session.place, f"{name} switched the model to {shown}.{later}")
        await self.chosen.apply_pending(session)
        return f"{session.conv.incident or session.sid} now runs on {code(shown)}.{later}"

    async def picked(self, pick: Pick) -> None:
        """A model picked from the menu: checked again, since the menu may be old and anyone can click."""
        session = self.sessions.get(pick.target)

        async def reply(text: str) -> None:
            if pick.answer is not None:
                with logged(log, "could not answer a pick", logging.WARNING):
                    await pick.answer(text)

        if pick.user not in self.responders:
            await reply(RESPONDERS_ONLY)
        elif session is None or session.conv.archived or session.question:
            await reply("That conversation is no longer open.")
        elif self.agents.models is None:
            await reply(NO_CHOICE)
        else:
            agent, model = await self.agents.resolve_choice(session, pick.value)
            if model is None:
                await reply(f"{code(pick.value[:80])} is no longer allowed. Ask again with `/incident model`.")
            else:
                await reply(await self._switch_by(pick.user, session, agent, model))

    async def usage_text(self, session: Session) -> str:
        label = session.conv.incident or session.sid
        lines = [f"**Usage of {label}** (now on {code(self.chosen.shown(session) or 'the default')})"]
        usage = session.conv.usage
        if not usage:
            lines.append("- nothing reported yet")
        totals = [0, 0, 0.0]
        for model, entry in sorted(usage.items()):
            tokens_in, tokens_out, cost = int(entry.get("in", 0)), int(entry.get("out", 0)), entry.get("cost", 0.0)
            totals = [totals[0] + tokens_in, totals[1] + tokens_out, totals[2] + float(cost)]
            lines.append(
                f"- {code(model)}: {tokens_in:,} in / {tokens_out:,} out tokens, ${float(cost):.4f}, "
                f"{int(entry.get('turns', 0))} turn(s)"
            )
        if len(usage) > 1:
            lines.append(f"- total: {totals[0]:,} in / {totals[1]:,} out tokens, ${totals[2]:.4f}")
        if usage and self.agents.models and self.agents.models.agent == "opencode-go":
            lines.append("- cost is at list price: calls the OpenCode Go subscription covers are not billed")
        if self.agents.backup and any(name.startswith(self.agents.backup.models.prefix) for name in usage):
            lines.append("- Claude Code's cost is at API prices: calls a Claude subscription covers are not billed")
        lines.append("")
        lines.append(await self._remaining_text(self.agents.agent_of(session)))
        return "\n".join(lines)

    async def _remaining_text(self, agent: str) -> str:
        """The limits of an agent's account: asked for now where that is possible, else as last heard in a turn."""
        choice, heard = self.agents.choice_of(agent), self.agents.limits_of(agent)
        if choice is not None and choice.reads_limits:
            asked = await choice.limits()
            if asked is None:
                return "What remains of the account's usage: the limits could not be read just now."
            limits = asked
            lines = ["What remains of the account's usage:"]
        elif heard:
            limits = [limit for _kind, limit in sorted(heard.items())]
            lines = ["What remains of the account's usage, as the provider last reported it:"]
        else:
            return "What remains of the account's usage: the provider does not report it."
        for limit in limits:
            used = "" if limit.utilization is None else f"{limit.utilization:.0%} used, "
            resets = f", resets {reset_text(limit.resets_at)}" if limit.resets_at else ""
            lines.append(f"- {limit.kind.replace('_', ' ')}: {used}{limit.status}{resets}")
        return "\n".join(lines)
