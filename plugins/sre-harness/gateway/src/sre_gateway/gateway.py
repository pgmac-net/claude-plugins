"""The gateway: routes chat to agent sessions and back.

One conversation per incident. It starts as a thread in the hub channel and,
once the agent has opened the tracking issue, moves to a private channel of
its own with the responders invited. Each conversation has one resumable
agent session that handles one message at a time; sessions stop when idle
and resume on the next message, and only a few run at once.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import secrets
import time
from collections.abc import Callable
from typing import Any

from sre_gateway import (
    attachments,
    busy,
    charts_view,
    harness,
    images,
    limit_warnings,
    prompts,
    questions,
    timeline_image,
)
from sre_gateway.agent import (
    DriverFactory,
    Limit,
    Notice,
    PermissionAnswer,
    Text,
    ToolCall,
    ToolOutput,
    TurnEnd,
)
from sre_gateway.agent_backup import Backup, BackupMixin
from sre_gateway.approvals import ApprovalBroker, Decision, Recorder
from sre_gateway.auto_approve import AutoApproveMixin
from sre_gateway.carry_on import link_to, logged, name_of, noted
from sre_gateway.chat import ChatAdapter, Click, Command, Incoming, NameTaken, Place, Posted
from sre_gateway.commands import CommandsMixin, Vitals
from sre_gateway.indicator import THINKING, IndicatedChat, activity_for
from sre_gateway.model_choice import ModelMixin, ModelRecorder
from sre_gateway.models import ModelChoice
from sre_gateway.moved_scripts import MovedScripts
from sre_gateway.naming import channel_name, chunks
from sre_gateway.notices import (
    QUESTION_BUSY,
    QUESTION_ENDED,
    QUESTION_PREEMPTED,
    QUESTION_REFUSAL,
    QUESTION_TURNS,
    RECLAIMED,
    TRIAGE_REFUSAL,
)
from sre_gateway.runner import Alert, Runner
from sre_gateway.security import NO_CONVERSATION, SECURITY, SecurityDesk, SecurityMixin
from sre_gateway.session import QUESTION, Session, Settings
from sre_gateway.stalled import StalledTriage
from sre_gateway.store import Conversation, Store
from sre_gateway.tracker import Tracker

log = logging.getLogger(__name__)

ARCHIVE_CHECK_SECONDS = 3600
ARCHIVE_FIRST_SECONDS = 60
START_ATTEMPTS = 3
START_RETRY_SECONDS = 30
MAX_TRACKED_CALLS = 200
STATUS_WORDS = frozenset({"status", "!status"})
TRIAGE, CHAT = "triage-only", "chat"
RUNNER_NAME = "the alert source"
DRILL_ALERT = re.compile(r"^alert\s+(\S+)\s*(.*)$", re.IGNORECASE | re.DOTALL)
DRILL_SECURITY = re.compile(r"^security\s+(\S+)$", re.IGNORECASE)
ENDED_QUESTIONS_KEPT = 200

PolicyChange = harness.audit.PolicyChange
PolicyRecorder = Callable[[PolicyChange], None]


class Gateway(  # pylint: disable=too-many-ancestors  # one mixin per concern
    CommandsMixin,
    ModelMixin,
    BackupMixin,
    SecurityMixin,
    AutoApproveMixin,
):  # pylint: disable=too-many-instance-attributes
    def __init__(  # noqa: PLR0913  # pylint: disable=too-many-arguments,too-many-locals
        self,
        settings: Settings,
        *,
        chat: ChatAdapter,
        tracker: Tracker,
        driver_factory: DriverFactory,
        record: Recorder,
        scrub: Callable[[str], str],
        runner: Runner | None = None,
        security: SecurityDesk | None = None,
        record_policy: PolicyRecorder | None = None,
        env_values: dict[str, str] | None = None,
        audit_closed: Callable[[str], bool] | None = None,
        draw_timeline: timeline_image.Drawer | None = None,
        models: ModelChoice | None = None,
        record_model: ModelRecorder | None = None,
        backup: Backup | None = None,
    ):
        self.settings = settings
        # Every post goes through the indicators, so the working line stays last and typing clears first.
        self.chat = IndicatedChat(chat)
        self.tracker = tracker
        self.runner = runner
        self.security = security
        self._driver_factory = driver_factory
        self._record_decision = record
        self._record_policy = record_policy
        # Each conversation's model (homelabia#657): the choice, the audit of changes, the account's limits.
        self.models = models
        self._record_model = record_model
        self.backup = backup  # the agent a conversation can be moved to (homelabia#668)
        self.limits: dict[str, Limit] = {}
        self._scrub = scrub
        self._pollers: list[asyncio.Task] = []
        self._source_failing = False
        self.vitals = Vitals.new()
        self.sessions: dict[str, Session] = {}
        self._stopping = False
        self.limit_watch = limit_warnings.LimitWatch(
            limit_warnings.LimitWarnings.load(settings.state_dir / limit_warnings.FILE),
            agent=settings.agent,
            hub=settings.hub,
            choice_of=self.choice_of,
            limits_of=self.limits_of,
            say=self._say,
            stopping=lambda: self._stopping,
        )
        self.busy_file = busy.BusyFile(
            settings.state_dir / busy.FILE,
            self.sessions,
            open_requests=lambda: self.broker.open_requests,  # the broker is made next, and reports to this
            stopping=lambda: self._stopping,
        )
        self.broker = ApprovalBroker(
            self.chat,
            approvers=settings.approvers,
            ttl_seconds=settings.approval_ttl,
            record=record,
            scrub=scrub,
            closed=audit_closed or (lambda _incident: False),
            changed=self.busy_file.publish,
        )
        self.store = Store(settings.state_dir / "conversations.json")
        self._slots = asyncio.Semaphore(settings.max_sessions)
        self._live = 0
        self._archiver: asyncio.Task | None = None
        self._busy_task: asyncio.Task | None = None
        # Sessions waiting for a free agent slot, and the threads of questions that have ended.
        self._waiting = 0
        self._ended_questions: dict[str, None] = {}
        self._env_values = env_values or {}
        self.charts_view = charts_view.ChartsView(
            chat=self.chat, scrub=scrub, save=self._save, timezone=settings.timezone, on=settings.charts
        )
        self.timeline_graphic = timeline_image.TimelineGraphic(
            chat=self.chat,
            scrub=scrub,
            save=self._save,
            timezone=settings.timezone,
            responders=list(settings.tracker_responders),
            on=settings.timeline,
            drawer=draw_timeline or timeline_image.draw_with_script,
            holds=self.charts_view.shows_timeline,
            redrawn=self.charts_view.update,
        )
        self.image_sharing = images.ImageSharing(
            chat=self.chat,
            scrub=scrub,
            save=self._save,
            say=self._say,
            tracker_for=self._tracker_for,
            linked=self.charts_view.update,
            evidence_dir=settings.evidence_dir,
        )
        self.stalled = StalledTriage(self.chat, self.sessions, runner, self._save, self._announce)
        self.moved_scripts = MovedScripts(record, self._log_question)

    # --- lifecycle -------------------------------------------------------------

    def load(self) -> None:
        for conv in self.store.load():
            if not conv.archived:
                self._add(conv)
        self._resume_security()

    async def run(self) -> None:
        self.load()
        self._archiver = asyncio.create_task(self._archive_loop())
        self._busy_task = asyncio.create_task(self.busy_file.beat())
        if self.runner is not None and self.runner.settings.enabled:
            self._pollers.append(asyncio.create_task(self._poll_loop()))
        if self.security is not None and self.security.config["enabled"]:
            self._pollers.append(asyncio.create_task(self._security_loop()))
        try:
            await self.chat.start(self)
        finally:
            await self.shutdown()

    async def shutdown(self) -> None:
        self._stopping = True  # busy.json says idle from here (ADR 0039)
        security = self.security.task if self.security else None
        for task in (self._archiver, self._busy_task, self.limit_watch.task, *self._pollers, security):
            if task:
                task.cancel()
        for session in list(self.sessions.values()):
            if session.worker:
                session.worker.cancel()
            await self._park(session)
            if session.question:
                self._log_question(session, "ended", "the gateway stopped")
        self._save()
        self.busy_file.publish()

    def _add(self, conv: Conversation) -> Session:
        session = Session(conv, sid=self.vitals.next_id())
        conv.last_active = conv.last_active or time.time()
        self.sessions[conv.key] = session
        session.worker = asyncio.create_task(self._work(session))
        self.busy_file.publish()
        return session

    def _save(self) -> None:
        # A question is never kept: it does not survive a restart, so it never resumes.
        self.store.save([s.conv for s in self.sessions.values() if not s.question])

    # --- chat events -------------------------------------------------------------

    async def on_command(self, command: Command) -> None:
        if await self.own_command(command):
            return
        if command.name == "sre":
            await self._start_question(command)
            return
        if command.name != "incident":
            return
        if command.user not in self.settings.responders:
            await self.chat.tell(Place(command.channel), command.user, "Only listed responders can start an incident.")
            return
        text, drill = self._drill(command.text)
        if not text:
            await self.chat.tell(Place(command.channel), command.user, "Usage: /incident [drill] <what is broken>")
            return
        if drill and await self._started_drill(command, text):
            return
        name = await self._name(command.user)
        kind = "a drill" if drill else "an incident"
        posted = await self.chat.post(Place(self.settings.hub), self._scrub(f"{name} started {kind}: {text}"))
        await self._start(command.user, name, text, Place(self.settings.hub, posted.ts), drill)

    async def _started_drill(self, command: Command, text: str) -> bool:
        """Whether a drill names a source's own path ('alert …' or 'security …'), which it then starts."""
        finding = DRILL_SECURITY.match(text)
        if finding:
            await self._security_drill(command.channel, command.user, finding.group(1))
            return True
        alert = DRILL_ALERT.match(text)
        if alert is None:
            return False
        if self.runner is None:
            await self.chat.tell(Place(command.channel), command.user, "This site has no runner configured.")
        else:
            # A drill of the alert path: the made-up alert starts a triage-only session, as a real one would.
            await self._start_triage([self.runner.drill(alert.group(1), alert.group(2).strip())], drill=True)
        return True

    async def on_message(self, message: Incoming) -> None:
        if message.user not in self.settings.responders:
            log.info("ignored a message from a user who is not a responder")
            return
        session = self._find(message)
        if session is not None:
            reads = await self._read_files(message, session.place)
            await self._converse(session, message, reads)
        elif message.thread is not None and f"{message.channel}:{message.thread}" in self._ended_questions:
            await self.chat.tell(Place(message.channel, message.thread), message.user, QUESTION_ENDED)
        elif self.security is not None and f"{message.channel}:{message.thread}" in self.security.threads:
            await self.chat.tell(Place(message.channel, message.thread), message.user, NO_CONVERSATION)
        elif message.channel == self.settings.hub and message.thread is None and message.mentions_bot:
            text, drill = self._drill(message.text)
            if text or message.files:
                place = Place(self.settings.hub, message.ts)
                reads = await self._read_files(message, place)
                name = await self._name(message.user)
                await self._start(message.user, name, self._with_files(text, reads), place, drill)

    async def _read_files(self, message: Incoming, place: Place) -> list[attachments.Read]:
        """Read a message's text attachments (ADR 0023); say to its sender, and only them, what was not read."""
        if not message.files:
            return []
        reads = await attachments.read_all(message.files, self.settings.attachments, self.chat.download, self._scrub)
        notice = attachments.skipped_notice(reads)
        if notice:
            with contextlib.suppress(Exception):
                await self.chat.tell(place, message.user, notice)
        return reads

    @staticmethod
    def _with_files(text: str, reads: list[attachments.Read]) -> str:
        """A message's text followed by its attachments as the agent should see them."""
        if not reads:
            return text
        return f"{text or '(no text)'}\n\n{attachments.prompt_block(reads)}"

    async def on_click(self, click: Click) -> None:  # on_pick: ModelMixin
        await self.broker.on_click(click)

    # --- conversations -----------------------------------------------------------

    @staticmethod
    def _drill(text: str) -> tuple[str, bool]:
        text = text.strip()
        if re.match(r"^drill\b", text, re.IGNORECASE):
            return text[5:].strip(" :-"), True
        return text, False

    def _find(self, message: Incoming) -> Session | None:
        for session in self.sessions.values():
            conv = session.conv
            if conv.archived or conv.channel != message.channel:
                continue
            if conv.thread is None or conv.thread == message.thread:
                return session
        return None

    async def _start(  # pylint: disable=too-many-arguments
        self, user: str, name: str, text: str, place: Place, drill: bool
    ) -> None:
        conv = Conversation(
            key=f"{place.channel}:{place.thread}",
            channel=place.channel,
            thread=place.thread,
            drill=drill,
            started_by=user,
        )
        session = self._add(conv)
        self._save()
        await session.queue.put(prompts.first_message(name, text, drill))

    async def _converse(self, session: Session, message: Incoming, reads: list[attachments.Read] | None = None) -> None:
        reads = reads or []
        text = message.text.strip()
        if not reads and text.lower() in STATUS_WORDS:
            await self.chat.post(session.place, self.status(session))
            return
        name = await self._name(message.user)
        if session.conv.incident:
            await self._mirror(session, message, name, reads)
        heard = self._with_files(text, reads)
        if session.conv.policy == TRIAGE:
            await self._end_triage(session, message, name)
            await session.queue.put(prompts.joined_message(name, heard))
            return
        if session.question:
            logged = "\n".join([text, *attachments.metadata_lines(reads)])
            self._log_question(session, "message", message.user, logged)
        if session.busy:
            await self.chat.tell(session.place, message.user, "Queued: the agent is still on the previous message.")
        await session.queue.put(f"[chat] {name}: {heard}")

    # --- questions -----------------------------------------------------------------

    async def _start_question(self, command: Command) -> None:
        """'/sre <question>': a read-only session in a hub thread that opens no incident (ADR 0022)."""
        where = Place(command.channel)
        if command.user not in self.settings.responders:
            await self.chat.tell(where, command.user, "Only listed responders can ask the agent.")
            return
        text = command.text.strip()
        if not self._question_room():
            await self.chat.tell(where, command.user, QUESTION_BUSY)
            return
        qlog = questions.QuestionLog(self.settings.state_dir / "questions", questions.new_id(), self._env_values)
        try:
            qlog.asked(command.user, text)
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            # A question that left no record is not asked.
            log.exception("could not write the question log")
            await self.chat.tell(where, command.user, "The question could not be recorded, so it was not asked.")
            return
        name = await self._name(command.user)
        posted = await self.chat.post(Place(self.settings.hub), self._scrub(f"{name} asked: {text}"))
        place = Place(self.settings.hub, posted.ts)
        conv = Conversation(
            key=f"{place.channel}:{place.thread}",
            channel=place.channel,
            thread=place.thread,
            started_by=command.user,
            policy=QUESTION,
        )
        session = self._add(conv)
        session.qlog = qlog
        await session.queue.put(prompts.question_message(name, text))

    def _question_room(self) -> bool:
        """Whether a question may take an agent session: only if one is still left for incident work.

        An ended incident's idle agent does not count: a question may reclaim it.
        """
        busy = self._live - len(self._reclaimable(for_question=True))
        return busy + self._waiting + 1 < self.settings.max_sessions

    def _reclaimable(self, for_question: bool) -> list[Session]:
        """Idle agents that hold a slot without doing work, in the order they are reclaimed.

        Ended incidents first (their work is done), then, unless a question is asking, idle
        security triages (they can wait) and idle questions (a person may still be asking);
        the longest idle first within each.
        """
        idle = [s for s in self.sessions.values() if s.driver is not None and not s.busy]
        ended = [s for s in idle if s.conv.ended and not s.question]
        asked = [] if for_question else [s for s in idle if s.question]
        security = [] if for_question else [s for s in idle if s.conv.origin == SECURITY and not s.conv.ended]
        return [s for group in (ended, security, asked) for s in sorted(group, key=lambda s: s.idle_since)]

    async def _reclaim(self, for_question: bool) -> bool:
        """Stop one reclaimable agent so other work can take its slot. False if there was none."""
        found = self._reclaimable(for_question)
        if not found:
            return False
        await self._release(found[0])
        return True

    async def _release(self, session: Session, notice: str | None = None, reason: str = "preempted") -> None:
        """Free a session's slot for other work: a question ends; an incident is parked, to resume later."""
        if session.question:
            await self._end_question(session, notice or QUESTION_PREEMPTED, reason)
            return
        await self._park(session)
        await self._say(session.place, notice or RECLAIMED)

    async def _after_question_turn(self, session: Session) -> None:
        if session.conv.ended:
            return
        session.turns += 1
        if session.turns >= QUESTION_TURNS:
            await self._end_question(
                session, f"This question reached its limit of {QUESTION_TURNS} turns. Ask again with `/sre`.", "turns"
            )

    async def _end_question(self, session: Session, notice: str | None, reason: str) -> None:
        """Stop a question for good: its slot is freed, its thread answers only with a pointer to /sre."""
        conv = session.conv
        if conv.ended:
            return
        conv.ended = conv.archived = True
        await self._park(session)
        self.sessions.pop(conv.key, None)
        self.busy_file.publish()
        self._ended_questions[conv.key] = None
        while len(self._ended_questions) > ENDED_QUESTIONS_KEPT:
            self._ended_questions.pop(next(iter(self._ended_questions)))
        self._log_question(session, "ended", reason)
        if notice:
            await self._say(session.place, notice)
        # The worker takes this as its signal to stop.
        await session.queue.put(None)

    def _log_question(self, session: Session, event: str, *args: Any) -> None:
        """Write one record to a question's log. A failure is reported in status, never raised."""
        if session.qlog is None:
            return
        with noted(log, session, "could not write the question log", "writing the question log"):
            getattr(session.qlog, event)(*args)

    # --- unattended triage ---------------------------------------------------------

    def _open_sessions(self, drill: bool) -> list[Session]:
        """Conversations whose incident is still being worked, real or drill; never a security one (ADR 0029).

        One the agent has closed or dismissed is not, even while its channel waits for the archive sweep.
        """
        return [
            s
            for s in self.sessions.values()
            if not s.question and not s.conv.archived and not s.conv.ended and s.conv.drill == drill
            if s.conv.origin != SECURITY
        ]

    async def on_alerts(self, alerts: list[Alert]) -> None:
        """New qualifying problems from one poll: into an open incident, else one new triage, else a notice."""
        if not alerts or self.runner is None:
            return
        lines = [alert.line() for alert in alerts]
        open_now = self._open_sessions(drill=False)
        if open_now:
            # The newest open incident hears about them; whether they belong to it is the agent's (and people's) call.
            session = open_now[-1]
            await self._say(session.place, "New alerts while this incident is open:\n" + "\n".join(lines))
            await session.queue.put(prompts.alert_in_incident(lines))
            self.stalled.remember_alerts(session.conv, alerts)
        else:
            # Only one unattended triage is ever being worked: while one is open, alerts join it (above).
            # Drills and incidents already closed or dismissed take no part in that choice.
            await self._start_triage(alerts, drill=False)
        self.runner.mark(alerts)

    async def _start_triage(self, alerts: list[Alert], drill: bool) -> None:
        lines = [alert.line() for alert in alerts]
        kind = "Drill: unattended triage" if drill else "Unattended triage"
        note = await self.stalled.retry_note(alerts)
        posted = await self.chat.post(
            Place(self.settings.hub), self._scrub(f"{kind}{note} started for:\n" + "\n".join(lines))
        )
        await self._unattended(
            posted,
            prompts.alert_message(lines, drill),
            drill=drill,
            started_by=RUNNER_NAME,
            token=secrets.token_hex(16),
            alerts=[] if drill else [alert.key for alert in alerts],
        )

    async def _unattended(  # noqa: PLR0913  pylint: disable=too-many-arguments
        self, posted: Posted, message: str, *, drill: bool, started_by: str, token: str, **fields: Any
    ) -> None:
        """A triage-only session in the thread of its hub post."""
        conv = Conversation(
            key=f"{posted.channel}:{posted.ts}",
            channel=posted.channel,
            thread=posted.ts,
            drill=drill,
            started_by=started_by,
            auto=True,
            policy=TRIAGE,
            triage_token=token,
            **fields,
        )
        session = self._add(conv)
        self._save()
        await session.queue.put(message)

    async def _end_triage(self, session: Session, message: Incoming, name: str) -> None:
        """A responder has spoken: the session leaves triage-only, once and for good, on the record."""
        conv = session.conv
        link = await link_to(self.chat, Posted(message.channel, message.ts))
        if conv.incident and self._record_policy is not None:
            with noted(log, session, "could not record the policy change", "recording the policy change"):
                self._record_policy(
                    PolicyChange(conv.incident, conv.session_id, TRIAGE, CHAT, f"{name} ({message.user})", link)
                )
        conv.policy = CHAT
        self.stalled.cancel_retries(conv)
        self._save()
        # The running agent was started with the triage-only rules; the next turn starts it again with the chat rules.
        if session.busy:
            session.release_after_turn = True
        else:
            await self._park(session)
        await self.chat.post(
            session.place,
            f"{name} has joined: this session is no longer triage-only. "
            "Commands outside the allow-list now raise approval requests.",
        )

    async def _poll_loop(self) -> None:
        assert self.runner is not None  # noqa: S101 - started only with a runner
        while True:
            await self.poll_once()
            await asyncio.sleep(self.runner.settings.poll_seconds)

    async def poll_once(self) -> None:
        assert self.runner is not None  # noqa: S101 - called only with a runner
        await self.stalled.expire()
        try:
            selection = await self.runner.poll(starting=not self._open_sessions(drill=False))
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("polling the alert source failed")
            if not self._source_failing:
                self._source_failing = True
                await self._announce(f"The alert source could not be read ({type(exc).__name__}); triage is paused.")
            return
        if self._source_failing:
            self._source_failing = False
            await self._announce("The alert source is readable again; triage resumes.")
        await self.on_alerts(selection.start)

    async def _mirror(
        self, session: Session, message: Incoming, name: str, reads: list[attachments.Read] | None = None
    ) -> None:
        """Copy a person's message to the tracking issue, so the issue stays the record.

        An attachment is described, never copied: a log can hold a secret the redaction misses, and the issue is
        not the place for it. The link leads to the original in chat (ADR 0023).
        """
        link = await link_to(self.chat, Posted(message.channel, message.ts))
        body = f"**{name}** (chat): {self._scrub(message.text.strip()) or ('(no text)' if reads else '')}"
        for line in attachments.metadata_lines(reads or []):
            body += f"\n\n{line}"
        if link:
            body += f"\n\n[message]({link})"
        with noted(log, session, "could not copy a message to the issue", "copying to the issue"):
            await self._tracker_for(session).comment(session.conv.incident or "", body)
            return
        await self.chat.post(session.place, "This message could not be copied to the tracking issue.")

    # --- the agent -----------------------------------------------------------------

    async def _work(self, session: Session) -> None:
        """Feed one session its messages, one turn at a time; stop the agent when idle."""
        idle = self.settings.question_idle_seconds if session.question else self.settings.idle_seconds
        while True:
            try:
                if session.driver is not None:
                    message = await asyncio.wait_for(session.queue.get(), idle)
                else:
                    message = await session.queue.get()
            except TimeoutError:
                if session.question:
                    minutes = max(1, idle // 60)
                    await self._end_question(
                        session,
                        f"This question ended after {minutes} minute(s) with no message. Ask again with `/sre`.",
                        "idle",
                    )
                    continue
                await self._park(session)
                continue
            if message is None:
                await self._park(session)
                return
            await self.apply_pending_model(session)
            session.indicator = await self.chat.open(lambda: session.place)
            try:
                if not await self._begin(session, message):
                    continue
                if session.held:
                    message = "\n\n".join([*session.held, message])
                    session.held.clear()
                session.indicator.set_activity(THINKING)
                await self.turn_with_failover(session, message)
            finally:
                indicator, session.indicator = session.indicator, None
                await self.chat.close(indicator)
            if session.question:
                await self._after_question_turn(session)
            await self._after_security_turn(session)
            if self._waiting and session.driver is not None and (session.question or session.conv.ended):
                # Work is waiting for a slot this session holds without needing it.
                await self._release(session)
            if session.release_after_turn:
                session.release_after_turn = False
                await self._park(session)

    async def _begin(self, session: Session, message: str) -> bool:
        """Have an agent ready for this message; False if there is none, after dealing with the message."""
        if session.question:
            if await self._ensure_driver(session):
                return True
            # One try, no waiting: a question that cannot start now is simply asked again later.
            await self._end_question(session, None, "did not start")
            return False
        if await self._start_with_retries(session):
            return True
        # Kept, not dropped: an alert's first message is the only time the agent hears of it.
        session.held.append(message)
        await self._after_security_turn(session)
        return False

    async def _start_with_retries(self, session: Session) -> bool:
        """Start the agent, trying again after a pause: a start can fail on a passing network or DNS fault."""
        for attempt in range(1, START_ATTEMPTS + 1):
            if await self._ensure_driver(session):
                return True
            if attempt < START_ATTEMPTS:
                wait = START_RETRY_SECONDS * attempt
                await self.chat.post(session.place, f"Trying again in {wait} seconds ({attempt} of {START_ATTEMPTS}).")
                await asyncio.sleep(wait)
        await self.chat.post(
            session.place,
            f"The agent did not start after {START_ATTEMPTS} tries. Its message is kept: "
            "send any message here and it goes to the agent first.",
        )
        return False

    async def _ensure_driver(self, session: Session) -> bool:
        if session.driver is not None:
            return True
        if session.conv.ended and session.question:
            return False
        if session.question:
            # A question never waits: a slot left free, or one an ended incident holds idle, or none.
            if self._question_room() and self._slots.locked():
                await self._reclaim(for_question=True)
            if not self._question_room() or self._slots.locked():
                await self.chat.post(session.place, QUESTION_BUSY)
                return False
        elif self._slots.locked():
            # Incident work never waits behind an agent that is only sitting idle.
            await self._reclaim(for_question=False)
            if self._slots.locked():
                await self.chat.post(
                    session.place, "All agent sessions are in use; this one starts as soon as one is free."
                )
        self._waiting += 1
        session.waiting = True
        try:
            await self._slots.acquire()
        finally:
            self._waiting -= 1
            session.waiting = False
        self.start_afresh(session)
        self.moved_scripts.note(session)
        triage = session.conv.triage_token if session.conv.policy == TRIAGE else None
        model = await self.model_for_start(session)
        agent, factory = self.agent_of(session), self.factory_for(session)
        driver = factory(
            lambda tool, data, call_id: self._ask(session, tool, data, call_id),
            triage,
            question=session.question,
            security=session.conv.triage_token if session.conv.origin == SECURITY else None,
            private=session.conv.origin == SECURITY,
            model=model,
        )
        try:
            await driver.start(session.conv.session_id)
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("the agent did not start")
            self._slots.release()
            session.last_problem = f"the agent did not start: {type(exc).__name__}"
            self.note_turn(session.last_problem)
            await self.chat.post(session.place, self._scrub(f"The agent did not start: {type(exc).__name__}: {exc}"))
            return False
        session.driver, session.driver_model, session.driver_agent = driver, model, agent
        # A started agent's shell is in the site root, wherever an earlier agent's was.
        session.shell_cwd = self.settings.read_only.cwd if self.settings.read_only else None
        session.shell_moves.clear()
        session.refused_calls.clear()
        session.conv.remember_session(driver.session_id, session.driver_agent)
        self._save()
        session.idle_since = time.monotonic()
        self._live += 1
        self.limit_watch.check(session)
        return True

    async def _park(self, session: Session) -> None:
        driver, session.driver = session.driver, None
        if driver is None:
            return
        session.conv.remember_session(driver.session_id, session.driver_agent)
        await driver.stop()
        self._live -= 1
        self._slots.release()
        self._save()

    async def _turn(self, session: Session, message: str) -> None:
        session.busy, session.busy_since, session.noticed = True, time.time(), False
        self.busy_file.publish()
        try:
            assert session.driver is not None  # noqa: S101 - _ensure_driver ran
            async for event in session.driver.turn(message):
                await self._on_event(session, event)
        finally:
            session.busy = False
            session.idle_since = time.monotonic()
            session.conv.last_active = time.time()
            self._save()
            self.busy_file.publish()
            self.limit_watch.check(session)

    async def _on_event(self, session: Session, event: object) -> None:  # noqa: PLR0912  # pylint: disable=too-many-branches
        if isinstance(event, Text):
            session.last_text = await self._say(session.place, event.text)
        elif isinstance(event, Notice):
            session.last_problem, session.noticed = event.text, True
            self.note_turn(event.text)
            await self._say(session.place, event.text)
        elif isinstance(event, ToolCall):
            self._note_security_tool(session)
            self._note_shell_move(session, event.name, event.input, event.tool_use_id)
            if len(session.calls) >= MAX_TRACKED_CALLS:
                session.calls.pop(next(iter(session.calls)))
            session.calls[event.tool_use_id] = event
            if session.question:
                self._log_question(session, "attempt", event.name, event.input, event.tool_use_id)
            if session.indicator is not None:
                session.indicator.set_activity(activity_for(event.name, event.input))
        elif isinstance(event, ToolOutput):
            if session.indicator is not None:
                session.indicator.set_activity(THINKING)
            await self.image_sharing.on_output(session, event)
            if session.question:
                # A question has no record to follow: its output is only logged, never read for incident calls.
                session.calls.pop(event.tool_use_id, None)
                self._log_question(session, "complete", event.tool_use_id, event.text, event.is_error)
                return
            await self._on_tool_output(session, event)
        elif isinstance(event, Limit):
            self.note_limit(event, session)
        elif isinstance(event, TurnEnd):
            session.conv.remember_session(event.session_id, session.driver_agent)
            self.note_usage(session, event)
            self.note_end(session, event.error)
            if event.error:
                session.last_problem = event.error
                await self._say(session.place, f"The agent stopped: {event.error}")
                if not session.conv.incident and not session.question:
                    # Nothing to keep warm: free the slot for others; the next message resumes the session.
                    session.release_after_turn = True

    async def _on_tool_output(self, session: Session, event: ToolOutput) -> None:
        call = session.calls.pop(event.tool_use_id, None)
        if call is None or call.name != "Bash" or event.is_error:
            return
        kind = harness.incident_call(command := str(call.input.get("command", "")))
        if kind in ("open", "attach", "promote"):
            state = harness.opened_incident(event.text)
            if state and not await self._refuses_record(session, state):
                before = session.conv.incident
                await self._incident_opened(session, state)
                if kind == "promote" and before:
                    await self._announce(
                        f"Unattended triage {before} promoted to incident {state['id']}: {state.get('url')}"
                    )
        elif kind == "close" and session.conv.incident:
            self._end(session)
            await self._announce(f"{self._label(session)} {session.conv.incident} resolved: {session.conv.title}")
        elif kind == "dismiss" and session.conv.incident:
            self._end(session)
            await self._announce(f"Unattended triage {session.conv.incident} dismissed: not an incident.")
        if kind in ("open", "attach", "promote", "close") or harness.changes_timeline_graphic(command):
            self.timeline_graphic.redraw(session)
        if kind in ("open", "attach", "promote", "close") or harness.changes_charts_view(command):
            self.charts_view.update(session)

    def _end(self, session: Session) -> None:
        """The incident is resolved or dismissed: it takes no more alerts and no triage slot."""
        session.conv.ended = True
        self._save()

    async def _decide(
        self, session: Session, tool: str, tool_input: dict[str, Any], tool_use_id: str
    ) -> PermissionAnswer:
        # A read-only command runs at once, recorded and shown, in every session but a security triage (ADR 0040).
        auto = await self._auto_approve(session, tool, tool_input, tool_use_id)
        if auto is not None:
            return auto
        if session.conv.policy == TRIAGE:
            return self._refuse_in_triage(session, tool, tool_input, tool_use_id)
        if session.question:
            # No approval request for a question: it is read-only for life (ADR 0022).
            self._log_question(session, "refused", tool, tool_input, tool_use_id)
            return PermissionAnswer(False, QUESTION_REFUSAL)
        link = await link_to(self.chat, session.last_text) if session.last_text is not None else None
        indicator = session.indicator
        if indicator is not None:
            await indicator.waiting()
        try:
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
                self._record_decision(
                    Decision.unasked(
                        session.conv.incident, "refused", tool, tool_input, tool_use_id, "triage-only session"
                    )
                )
        return PermissionAnswer(False, TRIAGE_REFUSAL)

    # --- incidents -----------------------------------------------------------------

    @staticmethod
    def _label(session: Session) -> str:
        return "Drill" if session.conv.drill else "Incident"

    async def _incident_opened(self, session: Session, state: dict[str, Any]) -> None:
        conv = session.conv
        if conv.ended and state.get("status") != "resolved":
            # Working an open incident again: it takes alerts and is no longer reclaimable.
            conv.ended = False
            self._save()
        if conv.incident == state["id"]:
            return
        conv.incident, conv.title, conv.drill = state["id"], state.get("title", ""), bool(state.get("drill"))
        self._save()
        if conv.thread is None:
            # Already in a channel of its own: attaching to another incident changes only the record.
            await self.chat.post(session.place, f"This channel now follows {conv.incident}: {state.get('url')}")
            return
        channel = await self._create_channel(session, state)
        if channel is None:
            return
        hub_thread = session.place
        try:
            await self.chat.invite(channel, sorted(self.settings.responders))
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("could not invite the responders")
            session.last_problem = "inviting the responders failed"
        conv.channel, conv.thread = channel, None
        del self.sessions[conv.key]
        conv.key = f"{channel}:None"
        self.sessions[conv.key] = session
        self._save()
        await self.chat.post(
            session.place,
            self._scrub(
                f"{self._label(session)} {conv.incident}: {conv.title}\nTracking issue: {state.get('url')}\n"
                "Messages from responders here reach the agent and are copied to the issue. "
                "Say `status` for the gateway's view."
            ),
        )
        link = self.chat.channel_link(channel)
        await self.chat.post(hub_thread, f"Continuing in {link}.", raw=True)
        # The title came from the agent: scrubbed and escaped before it sits beside the raw channel link.
        safe = [self.chat.escape(self._scrub(str(part))) for part in (conv.incident, conv.title, state.get("url"))]
        await self._announce(f"{self._label(session)} {safe[0]} opened: {safe[1]} · {safe[2]} · {link}", raw=True)

    async def _create_channel(self, session: Session, state: dict[str, Any]) -> str | None:
        for suffix in range(6):
            try:
                return await self.chat.create_private_channel(channel_name(state, suffix))
            except NameTaken:
                continue
            except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
                log.exception("could not create the incident channel")
                session.last_problem = f"creating the channel failed: {type(exc).__name__}"
                await self.chat.post(
                    session.place, "Could not create the incident channel; carrying on in this thread."
                )
                return None
        await self.chat.post(session.place, "Every channel name for this incident is taken; carrying on here.")
        return None

    async def _announce(self, text: str, raw: bool = False) -> None:
        """A one-line post in the hub. A raw text must already be scrubbed and escaped."""
        with contextlib.suppress(Exception):
            await self.chat.post(Place(self.settings.hub), text if raw else self._scrub(text), raw=raw)

    async def _archive_loop(self) -> None:
        # Soon after start, not an hour after: an incident closed while the gateway was down still holds
        # its conversation open until the first sweep.
        await asyncio.sleep(ARCHIVE_FIRST_SECONDS)
        while True:
            await self.archive_closed()
            self.prune_questions()
            await asyncio.sleep(ARCHIVE_CHECK_SECONDS)

    def prune_questions(self) -> None:
        """Remove question logs past their retention."""
        with logged(log, "could not prune the question logs"):
            questions.prune(self.settings.state_dir / "questions")
            self._prune_security()

    async def archive_closed(self) -> None:
        """Archive the channel of each incident whose tracking issue a person has closed."""
        for session in list(self.sessions.values()):
            conv = session.conv
            if conv.archived or conv.thread is not None or not conv.incident or session.busy:
                continue
            try:
                if not await self.tracker.is_closed(conv.incident):
                    continue
                await self.chat.post(session.place, "The tracking issue is closed; archiving this channel.")
                await self.chat.archive(conv.channel)
            except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
                log.exception("archive check failed for %s", conv.incident)
                continue
            conv.archived = True
            await session.queue.put(None)
            self._save()
            await self._announce(f"{self._label(session)} {conv.incident} closed; its channel is archived.")

    # --- helpers -------------------------------------------------------------------

    async def _say(self, place: Place, text: str) -> Posted | None:
        posted = None
        for part in chunks(self._scrub(text)):
            with logged(log, "could not post to chat"):
                posted = await self.chat.post(place, part)
        return posted

    async def _name(self, user: str) -> str:
        return await name_of(self.chat, user)
