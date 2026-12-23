"""Each incident's model: '/incident model', '/incident usage', the picker, and failover (homelabia#657, ADR 0041).

The gateway runs one agent; a conversation may run it on another model than the gateway's default. A choice
is the conversation's own, kept on its record, and takes effect from its agent's next turn: a working agent is
never interrupted. When a turn fails because of its model, not the account, the conversation moves to the next
fallback model and the message is sent again. A question always runs on the default.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sre_gateway import harness
from sre_gateway.agent import Limit, TurnEnd
from sre_gateway.chat import Choice, Command, Menu, Pick, Place
from sre_gateway.models import DEFAULT_WORD, ModelChoice, ModelInfo, add_usage
from sre_gateway.status import code

if TYPE_CHECKING:
    from sre_gateway.gateway import Session, Settings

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


class ModelMixin:
    """Mixed into Gateway, which owns the chat, the sessions and the agents."""

    settings: Settings
    sessions: dict[str, Session]
    models: ModelChoice | None
    limits: dict[str, Limit]
    _record_model: ModelRecorder | None

    # --- which model a conversation runs on -------------------------------------------------

    def model_of(self, session: Session) -> str | None:
        """The conversation's chosen model, None for the default. A question never has one."""
        conv = session.conv
        if session.question or not conv.model or conv.model_agent != self.settings.agent:
            return None
        return conv.model

    def model_shown(self, session: Session) -> str:
        """The model a conversation's agent runs on, or will run on from its next turn, named for people."""
        if self.models is None:
            return ""
        return self.models.shown(self.model_of(session))

    async def model_for_start(self, session: Session) -> str | None:
        """The model to start this conversation's agent on: its choice, unless that may no longer run."""
        conv = session.conv
        if not conv.model or session.question:
            return None
        stale = conv.model_agent != self.settings.agent or (
            self.models is not None and not self.models.still_allowed(conv.model)
        )
        if not stale:
            return conv.model
        old = conv.model
        await self._set_model(session, None, "stale", None, None)
        await self._say(
            session.place,
            f"The model chosen for this conversation ({old}) is no longer allowed here; "
            f"it runs on the default ({self.model_shown(session)}) from now.",
        )
        return None

    async def apply_pending_model(self, session: Session) -> None:
        """Between turns: stop an agent started on another model than the one now chosen; the next start uses it."""
        if session.driver is not None and not session.busy and session.driver_model != self.model_of(session):
            log.info("conversation %s moves to another model", session.conv.incident or session.sid)
            await self._park(session)

    async def _set_model(  # pylint: disable=too-many-arguments
        self, session: Session, model: str | None, cause: str, by: str | None, reason: str | None
    ) -> None:
        """Record a conversation's new model (None: the default) and, for an incident, write it to its audit log."""
        conv = session.conv
        old = self.model_of(session)
        default = self.models.default if self.models else None
        new = None if model == default else model
        conv.model, conv.model_agent = new, (self.settings.agent if new else None)
        self._save()
        if conv.incident and self._record_model is not None:
            try:
                self._record_model(ModelChange(conv.incident, conv.session_id, old, new, cause, by, reason))
            except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
                log.exception("could not record the model change")
                session.last_problem = f"recording the model change failed: {type(exc).__name__}"

    # --- failover -----------------------------------------------------------------------------

    async def turn_with_failover(self, session: Session, message: str) -> None:
        """Run one turn; when its model failed, move to the next fallback model and send the message again."""
        tried: set[str] = set()
        original = message
        while True:
            session.last_end = None
            await self._turn(session, message)
            end = session.last_end
            if end is None or not end.model_failed or self.models is None or session.question:
                return
            failed = session.driver_model or self.models.default or ""
            tried.add(failed)
            following = self.models.next_fallback(session.driver_model, tried)
            if following is None:
                if self.models.fallbacks:
                    session.held.append(original)
                    await self._say(
                        session.place,
                        "Every fallback model failed too. The message is kept: send any message here and it goes "
                        "to the agent first.",
                    )
                return
            reason = (end.error or "")[:REASON_CHARS]
            await self._set_model(session, following, "failover", None, reason)
            await self._say(
                session.place,
                f"{self.models.shown(failed or None)} failed ({reason}); switched to {self.models.shown(following)} "
                "and sending the message again. `/incident model` switches back.",
            )
            await self._park(session)
            if not await self._start_with_retries(session):
                session.held.append(original)
                return
            message = RETRY_PREFIX + original

    # --- usage --------------------------------------------------------------------------------

    def note_usage(self, session: Session, end: TurnEnd) -> None:
        """Add a turn's tokens and cost to its conversation, under the model it ran on."""
        session.last_end = end
        name = self.models.shown(session.driver_model) if self.models else (session.driver_model or DEFAULT_WORD)
        add_usage(session.conv.usage, name, end.tokens_in, end.tokens_out, end.cost_usd)

    def note_limit(self, event: Limit) -> None:
        self.limits[event.kind] = event

    async def usage_text(self, session: Session) -> str:
        label = session.conv.incident or session.sid
        lines = [f"**Usage of {label}** (now on {code(self.model_shown(session) or 'the default')})"]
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
        if usage and self.models and self.models.agent == "opencode-go":
            lines.append("- cost is at list price: calls the OpenCode Go subscription covers are not billed")
        lines.append("")
        lines.append(await self._remaining_text())
        return "\n".join(lines)

    async def _remaining_text(self) -> str:
        """The account's limits: asked for now where the provider can be asked, else as last heard in a turn."""
        if self.models is not None and self.models.reads_limits:
            asked = await self.models.limits()
            if asked is None:
                return "What remains of the account's usage: the limits could not be read just now."
            limits = asked
            lines = ["What remains of the account's usage:"]
        elif self.limits:
            limits = [limit for _kind, limit in sorted(self.limits.items())]
            lines = ["What remains of the account's usage, as the provider last reported it:"]
        else:
            return "What remains of the account's usage: the provider does not report it."
        for limit in limits:
            used = "" if limit.utilization is None else f"{limit.utilization:.0%} used, "
            resets = (
                f", resets {datetime.fromtimestamp(limit.resets_at, UTC).strftime('%Y-%m-%d %H:%M UTC')}"
                if limit.resets_at
                else ""
            )
            lines.append(f"- {limit.kind.replace('_', ' ')}: {used}{limit.status}{resets}")
        return "\n".join(lines)

    # --- the commands ---------------------------------------------------------------------------

    async def model_command(self, command: Command, text: str) -> bool:
        """'/incident model …' and '/incident usage …': whether this command was one, and if so, answer it."""
        words = text.split()
        if command.name != "incident" or not words or words[0].lower() not in ("model", "usage"):
            return False
        verb, rest = words[0].lower(), words[1:]
        here = self._channel_session(command.channel)
        session, wanted, problem = self._target(verb, rest, here)
        if session is None and problem is None:
            return False  # more words than the command takes: it is an incident's description
        if command.user not in self.settings.responders:
            await self._answer(command, RESPONDERS_ONLY)
        elif problem is not None:
            await self._answer(command, problem)
        elif verb == "usage":
            await self._answer(command, await self.usage_text(session))
        elif session.question:
            await self._answer(command, QUESTION_MODEL)
        elif self.models is None:
            await self._answer(command, NO_CHOICE)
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
            try:
                await command.choose(menu)
                return
            except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
                log.warning("could not offer the model menu", exc_info=True)
        await self._answer(command, menu.text)

    async def _menu(self, session: Session, refused: str | None) -> Menu:
        assert self.models is not None  # noqa: S101 - checked by the caller
        options = await self.models.options()
        current = self.model_of(session) or self.models.default
        label = session.conv.incident or session.sid
        lines = []
        if refused is not None:
            allowed = "the allow-list" if self.models.allowed else "the models the provider offers"
            lines.append(f"{code(refused[:80])} is not one of {allowed}.")
        lines.append(f"**Model of {label}**: {code(self.model_shown(session))}")
        if session.busy:
            lines.append("Its agent is working: a change applies from its next turn.")
        if self.models.fallbacks:
            lines.append(f"Failover order: {', '.join(code(m) for m in self.models.fallbacks)}")
        lines.append("")
        lines.append("Choose below, or `/incident model <model>` (`default` goes back to the default):")
        choices = []
        for info in options:
            marks = self._marks(info, current)
            lines.append(
                f"- {code(info.id)}{(' ' + marks) if marks else ''}{(': ' + info.price()) if info.price() else ''}"
            )
            choices.append(Choice(info.id, f"{info.id}{(' ' + marks) if marks else ''}", info.price()))
        if not options:
            lines.append("- (the provider's list could not be read)")
        return Menu(self._scrub("\n".join(lines)), "Choose a model", session.conv.key, tuple(choices))

    def _marks(self, info: ModelInfo, current: str | None) -> str:
        assert self.models is not None  # noqa: S101 - checked by the caller
        marks = []
        if info.id == current:
            marks.append("current")
        if info.id == self.models.default:
            marks.append("default")
        if info.id in self.models.fallbacks:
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
        assert self.models is not None  # noqa: S101 - checked by the caller
        model = self.models.default if wanted.lower() == DEFAULT_WORD else await self.models.resolve(wanted)
        if model is None:
            await offer()
            return
        reply = await self._switch_by(user, session, model)
        if answer is not None:
            try:
                await answer(reply)
                return
            except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
                log.warning("could not answer a model change directly", exc_info=True)
        await self.chat.tell(Place(session.conv.channel, session.conv.thread), user, reply)

    async def _switch_by(self, user: str, session: Session, model: str | None) -> str:
        """A responder's switch: recorded, said in the conversation, and the reply for them."""
        assert self.models is not None  # noqa: S101 - checked by the caller
        shown = self.models.shown(model)
        if (model or None) == (self.model_of(session) or self.models.default):
            return f"{session.conv.incident or session.sid} already runs on {code(shown)}."
        name = await self._name(user)
        await self._set_model(session, model, "responder", f"{name} ({user})", None)
        later = " It applies from the agent's next turn." if session.busy else ""
        await self._say(session.place, f"{name} switched the model to {shown}.{later}")
        await self.apply_pending_model(session)
        return f"{session.conv.incident or session.sid} now runs on {code(shown)}.{later}"

    async def on_pick(self, pick: Pick) -> None:
        """A model picked from the menu: checked again, since the menu may be old and anyone can click."""
        session = self.sessions.get(pick.target)

        async def reply(text: str) -> None:
            if pick.answer is not None:
                try:
                    await pick.answer(text)
                except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
                    log.warning("could not answer a pick", exc_info=True)

        if pick.user not in self.settings.responders:
            await reply(RESPONDERS_ONLY)
        elif session is None or session.conv.archived or session.question:
            await reply("That conversation is no longer open.")
        elif self.models is None:
            await reply(NO_CHOICE)
        else:
            model = await self.models.resolve(pick.value)
            if model is None:
                await reply(f"{code(pick.value[:80])} is no longer allowed. Ask again with `/incident model`.")
            else:
                await reply(await self._switch_by(pick.user, session, model))

    if TYPE_CHECKING:
        # Provided by Gateway and its other mixins.
        chat: Any
        _save: Callable[[], None]
        _say: Callable[[Place, str], Awaitable[Any]]
        _name: Callable[[str], Awaitable[str]]
        _answer: Callable[[Command, str], Awaitable[None]]
        _scrub: Callable[[str], str]
        _park: Callable[[Session], Awaitable[None]]
        _turn: Callable[[Session, str], Awaitable[None]]
        _start_with_retries: Callable[[Session], Awaitable[bool]]
