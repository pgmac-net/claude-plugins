"""The slash commands the gateway answers itself, with no agent: help, status and release (homelabia#397).

They work when Claude is unavailable or its usage is spent, because nothing here
starts or asks an agent. Each is taken only when it is the whole command, so
'/sre status of ingress?' is still a question and '/incident help desk is down'
still starts an incident.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, TypeVar

from sre_gateway import cluster, github_token, harness
from sre_gateway.agent_backup import agent_name
from sre_gateway.carry_on import logged
from sre_gateway.chat import Command, Place
from sre_gateway.naming import chunks
from sre_gateway.notices import QUESTION_TURNS
from sre_gateway.session import SECURITY, open_sessions
from sre_gateway.status import (
    AgentLine,
    Alerts,
    Facts,
    Health,
    Incidents,
    ModelLine,
    Models,
    Security,
    code,
    duration,
    render,
    running_on,
)

if TYPE_CHECKING:
    from sre_gateway.agent_backup import Agents
    from sre_gateway.approvals import ApprovalBroker
    from sre_gateway.chat import ChatAdapter, Posted
    from sre_gateway.indicator import IndicatedChat
    from sre_gateway.model_choice import ChosenModels, ModelCommands
    from sre_gateway.runner import Runner
    from sre_gateway.security import SecurityDesk
    from sre_gateway.session import Session, Settings
    from sre_gateway.slots import Slots
    from sre_gateway.tracker import Tracker

log = logging.getLogger(__name__)

T = TypeVar("T")
READ_SECONDS = 10
STATUS = re.compile(r"status( share)?", re.IGNORECASE)
RELEASE = re.compile(r"release(?: (\S+))?", re.IGNORECASE)
RELEASE_USAGE = "To free an idle agent: `/{name} release <id>`, with only the id that `/sre status` shows."
NOT_AN_INCIDENT = "No incident was started. To start one, describe what is broken in more words."
RESPONDERS_ONLY = "Only listed responders can see the status or release an agent."
NO_ROOM = "no agent session would be left free for incident work"
RELEASED = "The agent was released by {name}. Your next message here resumes it."
QUESTION_RELEASED = "This question was ended by {name} to free the agent. Ask again with `/sre`."
# An answer is at most this long per message, and the platform allows only a few messages per command.
ANSWER_CHUNK, ANSWER_PARTS = 10_000, 4


@dataclass
class Vitals:
    """What the gateway has seen of its agents and its alert source since it started."""

    started: float
    scrub: Callable[[str], str]
    last_ok: float | None = None
    last_error: tuple[float, str] | None = None
    issued: int = 0
    source_failing: bool = False

    def next_id(self) -> str:
        """A short id for a conversation, never given to another one while the gateway runs."""
        self.issued += 1
        return f"a{self.issued}"

    def note_turn(self, error: str | None) -> None:
        """Remember how an agent's latest turn went, for status: finished, or the error that stopped it."""
        if error is None:
            self.last_ok = time.time()
        else:
            self.last_error = (time.time(), self.scrub(error))

    def note_end(self, session: Session, error: str | None) -> None:
        """A turn ended. One whose agent reported a problem did not finish, even if it ended without an error."""
        if error or not session.noticed:
            self.note_turn(error)


def sre_help(settings: Settings) -> str:
    minutes = max(1, settings.question_idle_seconds // 60)
    return "\n".join(
        [
            "**/sre**: ask the agent, or the gateway itself",
            f"- `/sre <question>`: a read-only question, answered in a hub thread. Ends after {QUESTION_TURNS} turns "
            f"or {minutes} minutes with no message. Needs an agent session to spare.",
            "- `/sre status`: alerts, incidents, agents, models, provider usage and health. "
            "No agent needed; only you see it.",
            "- `/sre status share`: the same, posted in the hub.",
            "- `/sre release <id>`: free an idle agent, by the id `/sre status` shows. Changes no incident.",
            "- `/sre stop <id>`: stop a working agent's turn; in its thread, `stop` on its own does the same.",
            "- `/sre help`: this.",
            "",
            "All but help are for listed responders. To start an incident: `/incident help`.",
        ]
    )


def incident_help(alerts: bool, security: bool) -> str:
    lines = [
        "**/incident**: start an incident",
        "- `/incident <what is broken>`: start an incident in a hub thread; it gets its own channel.",
        "- `/incident drill <text>`: a practice incident. Nothing is changed.",
    ]
    if alerts:
        lines.append(
            "- `/incident drill alert <host>[/check] <text>`: practise an unattended triage of a made-up alert."
        )
    if security:
        lines.append("- `/incident drill security <owner/repo#N>`: practise a security triage on a drill issue.")
    lines += [
        "- `/incident model [<model>|default]`: in an incident's channel, show its model and choose another, "
        "or move it to the backup agent if there is one. "
        "Elsewhere, name it: `/incident model <id> [<model>]`.",
        "- `/incident stop [<id>]`: stop the agent's turn now, whatever it is doing. In the conversation itself, "
        "`stop` on its own does the same.",
        "- `/incident usage [<id>]`: the tokens and cost an incident has used, by model.",
        "- `/incident status`: the same as `/sre status`.",
        "- `/incident release <id>`: the same as `/sre release`.",
        "- `/incident help`: this.",
        "",
        "Mentioning the bot in the hub does the same: `status`, `help` and the others above are read as commands, "
        "and anything else starts an incident.",
        "In a conversation, `status` on its own gives the gateway's view of that conversation.",
        "All but help are for listed responders. To ask without opening an incident: `/sre help`.",
    ]
    return "\n".join(lines)


async def _attempt(name: str, work: Awaitable[T]) -> tuple[T | None, str | None]:
    """(result, None), or (None, why not) for a source that failed or took too long. The type of error only."""
    try:
        return await asyncio.wait_for(work, READ_SECONDS), None
    except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
        log.warning("status: the %s could not be read", name, exc_info=True)
        return None, type(exc).__name__


async def answer_command(
    chat: ChatAdapter | IndicatedChat, scrub: Callable[[str], str], command: Command, text: str
) -> None:
    """Say something only the asker sees: through the command itself where the platform can, else in the channel.

    Only the command's own response reaches a channel the gateway is not in.
    """
    for part in chunks(scrub(text), ANSWER_CHUNK)[:ANSWER_PARTS]:
        if command.answer is not None:
            with logged(log, "could not answer a command directly", logging.WARNING):
                await command.answer(part)
                continue
        with contextlib.suppress(Exception):
            await chat.tell(Place(command.channel), command.user, part)


def _readable(enabled: bool, failing: bool, last_read: float | None) -> str:
    if not enabled:
        return "not polled (disabled)"
    if failing:
        return "could not be read at the last poll"
    return "readable at the last poll" if last_read else "not polled yet"


@dataclass(frozen=True)
class GatewayStatus:  # pylint: disable=too-many-instance-attributes
    """What the gateway knows of itself: its agents, alerts, incidents and sources."""

    settings: Settings
    sessions: Mapping[str, Session]
    slots: Slots
    vitals: Vitals
    broker: ApprovalBroker
    agents: Agents
    chosen: ChosenModels
    tracker: Tracker
    runner: Runner | None
    security: SecurityDesk | None
    # What holds a security triage back now, and the outage if that is what it is.
    security_busy: Callable[[], tuple[str, Session | None] | None]

    def of(self, session: Session) -> str:
        conv = session.conv
        if session.busy:
            agent = "working"
        elif session.driver is not None:
            agent = "idle"
        else:
            agent = "stopped (the next message resumes it)" if conv.session_id else "not started"
        first = (
            f"Question: read-only, no incident; turns used {session.turns} of {QUESTION_TURNS}"
            if session.question
            else f"Incident: {conv.incident or 'not opened yet'}{' (drill)' if conv.drill else ''}"
        )
        lines = [
            first,
            f"Started by: {'the alert source' if conv.auto else 'a responder'}; policy: {conv.policy}",
            f"Agent: {agent}; messages queued: {session.queue.qsize()}",
            f"Approval requests open: {self.broker.open_requests}",
            f"Agent sessions in use: {self.slots.live} of {self.slots.size}",
        ]
        model, following = self._models_of(session)
        if model:
            lines.insert(3, f"Model: {running_on(model, following) if following else model}")
        if session.last_problem:
            lines.append(f"Last problem: {session.last_problem}")
        return "\n".join(lines)

    async def facts(self) -> Facts:
        (alerts, incidents, reach, usage) = await asyncio.gather(
            self._alert_facts(), self._incident_facts(), cluster.state(), self._usage_texts()
        )
        agents = [
            self._agent_line(s) for s in self.sessions.values() if s.driver is not None or s.indicator is not None
        ]
        return Facts(
            now=datetime.now(UTC),
            timezone=self.settings.timezone,
            max_sessions=self.slots.size,
            live=self.slots.live,
            waiting=self.slots.waiting,
            agents=agents + self._quiet_lines(),
            alerts=alerts,
            incidents=incidents,
            security=self.security_facts(),
            question_block=None if self.slots.question_room() else NO_ROOM,
            health=self._health_facts(reach),
            models=self._model_facts(),
            usage=usage,
        )

    def _models_of(self, session: Session) -> tuple[str, str]:
        """(the model a conversation is on, the one it moves to when the turn under way ends, if another)."""
        chosen = self.chosen.shown(session)
        if session.driver is None or not session.busy:
            return chosen, ""
        choice = self.agents.choice_of(session.driver_agent)
        running = choice.shown(session.driver_model) if choice is not None else chosen
        return running, chosen if chosen != running else ""

    def _model_facts(self) -> Models | None:
        """The default model and the open conversations on another, stopped ones too: their next message uses it."""
        choice = self.agents.models
        if choice is None:
            return None
        others = []
        for session in self.sessions.values():
            stopped = session.driver is None and session.indicator is None and not session.waiting
            if session.question or session.conv.archived or (stopped and session.conv.ended):
                continue
            model, following = self._models_of(session)
            if following or model != choice.shown(None):
                state = "stopped" if stopped else self._state(session)[0]
                others.append(ModelLine(session.conv.incident or session.sid, model, state, following))
        return Models(
            agent=agent_name(self.agents.main),
            default=choice.shown(None) if choice.default else "",
            fallbacks=[choice.shown(model) for model in choice.fallbacks],
            others=others,
        )

    async def _usage_texts(self) -> list[str]:
        """What remains of each account's usage. Each read has its own time limit and never raises."""
        agents, backup = self.agents, self.agents.backup
        if agents.models is None:
            return []
        names = [agents.main] + ([backup.agent] if backup is not None and not backup.problem else [])
        return list(await asyncio.gather(*(agents.remaining_text(name, agent_name(name)) for name in names)))

    async def _alert_facts(self) -> Alerts | None:
        if self.runner is None:
            return None
        last_read = self.runner.last_read
        work = self.runner.overview(starting=not open_sessions(self.sessions, drill=False))
        found, error = await _attempt("alert source", work)
        if found is None:
            return Alerts(None, {}, error, last_read)
        return Alerts(*found)

    async def _incident_facts(self) -> Incidents:
        summary, error = await _attempt("tracker", self.tracker.summary())
        known = [
            f"{s.conv.incident or 'no record yet'} {s.conv.title}".strip()
            for s in self.sessions.values()
            if not s.question and not s.conv.archived
        ]
        return Incidents(summary, error, known)

    def _state(self, session: Session) -> tuple[str, float | None]:
        """(what the session's agent is doing, for how many seconds)."""
        now = time.time()
        asked = self.broker.waiting_since(session.place)
        if session.busy and asked is not None:
            return "approval", now - asked
        if session.busy:
            return "working", now - session.busy_since
        if session.waiting:
            return "waiting", None
        if session.indicator is not None:
            return "starting", None
        return "idle", time.monotonic() - session.idle_since

    @staticmethod
    def _what(session: Session) -> str:
        conv = session.conv
        if session.question:
            return "question"
        if conv.origin == SECURITY:
            what = f"security triage of {conv.project}" if conv.project else "security triage"
        else:
            what = "unattended triage" if conv.auto and conv.policy == "triage-only" else "incident"
        return f"{what}{', drill' if conv.drill else ''}{'' if conv.incident else ' (no record yet)'}"

    def _agent_line(self, session: Session) -> AgentLine:
        state, seconds = self._state(session)
        parks = None
        if state == "idle" and seconds is not None:
            limit = self.settings.question_idle_seconds if session.question else self.settings.idle_seconds
            parks = datetime.fromtimestamp(time.time() + max(0, limit - seconds), UTC)
        model, following = self._models_of(session)
        return AgentLine(
            id=session.conv.incident or session.sid,
            what=self._what(session),
            state=state,
            seconds=seconds,
            parks_at=parks,
            releasable=self.release_problem(session) is None,
            reclaimable=session in self.slots.reclaimable(for_question=False),
            model=model,
            next_model=following,
        )

    def _quiet_projects(self) -> list[str]:
        """The projects of quiet security triages running now: they hold a slot and have no conversation."""
        if self.security is None:
            return []
        conversations = {s.conv.triage_token for s in self.sessions.values()}
        found = []
        for token in sorted(self.security.running - conversations):
            batch = harness.security_triage.read_batch(token)
            found.append(batch.project if batch else "a project")
        return found

    def _quiet_lines(self) -> list[AgentLine]:
        # They always run on the gateway's own agent and its default model.
        model = self.agents.models.shown(None) if self.agents.models is not None else ""
        return [
            AgentLine("", f"security triage of {project}", "working", model=model) for project in self._quiet_projects()
        ]

    def security_facts(self) -> Security | None:
        desk = self.security
        if desk is None:
            return None
        running = [s.conv.project for s in self.sessions.values() if s.conv.triage_token in desk.running]
        busy = self.security_busy()
        paused = desk.paused_text()
        room = None if self.slots.question_room() else NO_ROOM
        return Security(
            enabled=bool(desk.config["enabled"]),
            cap=int(desk.config["daily_sessions"]),
            used=desk.used_today(),
            running=running + self._quiet_projects(),
            gave_up=list(desk.state.gave_up),
            block=f"paused until {paused}, after an error before it read its issues"
            if paused
            else (busy[0] if busy else room),
            paused=paused,
            held=(
                f"{desk.held.by} (for {duration(desk.now() - desk.held.since)})"
                if desk.held.since is not None
                else None
            ),
        )

    def _health_facts(self, reach: str = cluster.NOT_CONFIGURED) -> Health:
        sources = {}
        if self.runner is not None:
            enabled = self.runner.settings.enabled
            sources["Alert source"] = _readable(enabled, self.vitals.source_failing, self.runner.last_read)
        if self.security is not None:
            enabled = bool(self.security.config["enabled"])
            sources["Security source"] = _readable(enabled, self.security.failing, self.security.last_read)
        # Asked when status runs, never at startup: the gateway must start while the API is down.
        sources["Cluster"] = reach
        # Read from the minter's token.json, never the token and never GitHub (ADR 0038).
        sources["GitHub"] = github_token.state(now=time.time())
        if self.agents.backup is not None:
            sources["Backup agent"] = self.agents.backup.state()
        return Health(
            version=harness.plugin_version(),
            uptime=time.time() - self.vitals.started,
            sources=sources,
            last_ok=self.vitals.last_ok,
            last_error=self.vitals.last_error,
        )

    def release_problem(self, session: Session) -> str | None:
        """Why this session's agent may not be released now, or None. Only an agent doing nothing may be."""
        if session.driver is None and session.indicator is None:
            return "it has no agent running"
        state, _seconds = self._state(session)
        if state == "approval":
            return "its agent is waiting for approval; answer the request first"
        if state == "working":
            return "its agent is working; it frees the agent when its turn ends"
        if state != "idle":
            return "its agent is starting" if state == "starting" else "it is waiting for an agent"
        if not session.queue.empty():
            return "a message is waiting for its agent"
        return None


@dataclass(frozen=True)
class Commands:
    """Answers the commands that need no agent."""

    settings: Settings
    sessions: Mapping[str, Session]
    status: GatewayStatus
    model_commands: ModelCommands
    answer: Callable[[Command, str], Awaitable[None]]
    # A person's name in the chat.
    name: Callable[[str], Awaitable[str]]
    say: Callable[[Place, str], Awaitable[Posted | None]]
    # Frees a session's slot: a question ends, an incident's agent is parked.
    release: Callable[[Session, str, str], Awaitable[None]]
    # '/incident stop': whether the command was one, and if so, answers it.
    stop: Callable[[Command, str], Awaitable[bool]]

    async def own(self, command: Command) -> bool:
        """Whether this command is the gateway's own to answer, and if so, answer it."""
        if command.name not in ("sre", "incident"):
            return False
        text = " ".join(command.text.split())
        if text.lower() in ("", "help"):
            await self.answer(command, self._help(command.name))
            return True
        if await self.stop(command, text) or await self.model_commands.command(command, text):
            return True
        status = STATUS.fullmatch(text)
        release = RELEASE.fullmatch(text)
        if not status and not release:
            # Last, so that every real command has been read first.
            return await self._slip(command, text)
        if command.user not in self.settings.responders:
            await self.answer(command, RESPONDERS_ONLY)
        elif release:
            await self._release_command(command, release.group(1))
        else:
            await self._status_command(command, share=bool(status and status.group(1)))
        return True

    def _help(self, name: str) -> str:
        if name == "sre":
            return sre_help(self.settings)
        return incident_help(self.status.runner is not None, self.status.security is not None)

    async def _status_command(self, command: Command, share: bool) -> None:
        text = render(await self.status.facts(), shared=share)
        if not share:
            await self.answer(command, text)
            return
        name = await self.name(command.user)
        posted = await self.say(Place(self.settings.hub), f"{name} shared the status.\n\n{text}")
        await self.answer(command, "Shared in the hub." if posted else "The status could not be posted in the hub.")

    async def _slip(self, command: Command, text: str) -> bool:
        """Whether this '/incident' is a mistyped command and not a description; if so, say so (homelabia#722).

        An incident's record may be public, so 'relase <id>' and 'release <id> please' must not open one.
        """
        if command.name != "incident" or command.user not in self.settings.responders:
            return False  # who may not start an incident is refused later, and not told which ids exist
        words = text.lower().split()
        if len(words) < 2 or words[0] == "drill" or not self._with_id(words[1]):
            return False
        if len(words) > 2 and words[0] != "release":
            return False
        await self.answer(command, f"{RELEASE_USAGE.format(name=command.name)}\n{NOT_AN_INCIDENT}")
        return True

    async def _release_command(self, command: Command, wanted: str | None) -> None:
        # Read before the release: a question that is released is gone after it.
        known = wanted is not None and bool(self._with_id(wanted))
        if wanted is None:
            text = RELEASE_USAGE.format(name=command.name)
        else:
            text = await self._release_by_id(command.user, wanted)
        if command.name == "incident" and not known:
            text = f"{text}\n{NOT_AN_INCIDENT}"
        await self.answer(command, text)

    def _with_id(self, wanted: str) -> list[Session]:
        wanted = wanted.lower()
        return [s for s in self.sessions.values() if wanted in (s.sid.lower(), (s.conv.incident or "").lower())]

    async def _release_by_id(self, user: str, wanted: str) -> str:
        """Free one idle agent's slot. Its conversation keeps its session; a question ends."""
        name = await self.name(user)
        # No await from here until the release itself: what is checked is what is released.
        matches = self._with_id(wanted)
        if not matches:
            live = [s.conv.incident or s.sid for s in self.sessions.values() if s.driver is not None]
            known = ", ".join(code(item) for item in live) if live else "none"
            return f"No conversation has the id {code(wanted[:80])}. Agents in use: {known}"
        session = next((s for s in matches if s.driver is not None), matches[0])
        label = code(session.conv.incident or session.sid)
        problem = self.status.release_problem(session)
        if problem is not None:
            return f"{label} was not released: {problem}."
        log.info("agent of %s released by %s", session.conv.incident or session.sid, user)
        await self.release(session, (QUESTION_RELEASED if session.question else RELEASED).format(name=name), "released")
        return f"{label} released: {self.status.slots.live} of {self.status.slots.size} agents in use."
