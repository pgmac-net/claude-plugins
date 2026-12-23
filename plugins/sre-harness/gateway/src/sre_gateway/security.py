"""Security triage in the gateway (ADR 0029): the finding-issue source, and the sessions it starts.

Which issues qualify and how they are batched is decided in the plugin's
security_triage.py. This module adds the polling side: fetching off the event
loop, the record of attempts, cooldowns and the daily count kept across
restarts, and running a batch. A quiet batch is one turn with no conversation;
an urgent one is an unattended triage with its own origin, so outage alerts
are never relayed into it and it never stops an outage triage starting.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol
from zoneinfo import ZoneInfo

from sre_gateway import harness, prompts, questions
from sre_gateway.agent import AgentDriver, Limit, PermissionAnswer, ToolCall, ToolOutput, TurnEnd
from sre_gateway.chat import Place
from sre_gateway.store import write_private
from sre_gateway.tracker import PrivateOnly, Tracker

if TYPE_CHECKING:
    from sre_gateway.gateway import Session

log = logging.getLogger(__name__)

Issue = harness.security_triage.Issue
Batch = harness.security_triage.Batch
Selection = harness.security_triage.Selection
select = harness.security_triage.select

SECURITY = "security"
SECURITY_NAME = "the security source"
QUIET_LIMIT_SECONDS = 1800
# How long an outage may keep security triage waiting before the hub is told.
HOLD_NOTICE_SECONDS = 6 * 3600
# After a session that never read its batch (an API limit, say): no session starts for 1 h, then 2 h, then 4 h.
PAUSE_SECONDS = 3600
PAUSE_MAX_SECONDS = 4 * 3600
# An issue given up on is tried again this long after its last attempt (homelabia#473).
GIVE_UP_DAYS = 7
THREADS_KEPT = 200
STATE_DAYS = 90
NO_CONVERSATION = "This was a security triage, not a conversation. Ask with `/sre`, or read the linked issues."
SECURITY_REFUSAL = (
    "Refused without asking: this is a security triage, which may only read and submit its comments. "
    "Do not retry; say in --not-checked what this would have checked or changed."
)


class SecurityFeed(Protocol):
    async def issues(self) -> list[Issue]:
        """Every open finding issue the source reports now."""

    async def drill_issue(self, ref: str) -> Issue:
        """One drill issue; raises SiteError if it is not one."""


class CodeHostFeed:
    """Finding issues read through the gh CLI the harness already uses."""

    def __init__(self, config: dict[str, Any]):
        self._config = config

    async def issues(self) -> list[Issue]:
        return await asyncio.to_thread(harness.security_triage.fetch, self._config)

    async def drill_issue(self, ref: str) -> Issue:
        return await asyncio.to_thread(harness.security_triage.live_issue, ref, self._config, True)


@dataclass
class SecurityState:
    """Sessions an issue has been in, when each project's last one started, and today's count, kept on disk."""

    path: Path
    attempts: dict[str, int] = field(default_factory=dict)
    cooldowns: dict[str, float] = field(default_factory=dict)
    day: str = ""
    count: int = 0
    # What the hub has been told: the day the cap notice was posted, and the issues given up on.
    cap_notice: str = ""
    gave_up: list[str] = field(default_factory=list)
    # When each issue last had a session. Missing for state written before 0.34.0.
    last_attempt: dict[str, float] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> SecurityState:
        state = cls(path)
        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            state.attempts = {str(k): int(v) for k, v in (raw.get("attempts") or {}).items()}
            state.cooldowns = {str(k): float(v) for k, v in (raw.get("cooldowns") or {}).items()}
            state.day, state.count = str(raw.get("day") or ""), int(raw.get("count") or 0)
            state.cap_notice = str(raw.get("cap_notice") or "")
            state.gave_up = [str(ref) for ref in raw.get("gave_up") or []]
            state.last_attempt = {str(k): float(v) for k, v in (raw.get("last_attempt") or {}).items()}
        return state

    def save(self) -> None:
        data = {
            "v": 1,
            "attempts": self.attempts,
            "cooldowns": self.cooldowns,
            "day": self.day,
            "count": self.count,
            "cap_notice": self.cap_notice,
            "gave_up": self.gave_up,
            "last_attempt": self.last_attempt,
        }
        write_private(self.path, json.dumps(data, indent=2, sort_keys=True) + "\n")


@dataclass
class Spent:
    """What starting one batch used up, so a session that never read it can give it back."""

    day: str
    project: str
    cooldown: float | None
    attempts: dict[str, int | None]
    last: dict[str, float | None]


@dataclass
class Hold:
    """Since when an outage has kept waiting work back, which one, and whether the hub was told.

    Kept in memory only: a restart arms the notice again.
    """

    since: float | None = None
    by: str = ""
    told: bool = False


class SecurityDesk:  # pylint: disable=too-many-instance-attributes
    """Decides, each poll, which batch starts. Holds no chat or agent logic."""

    def __init__(  # noqa: PLR0913  pylint: disable=too-many-arguments
        self,
        config: dict[str, Any],
        feed: SecurityFeed,
        state: SecurityState,
        *,
        timezone: str,
        log_dir: Path,
        clock=time.time,
    ):
        self.config = config
        self.feed = feed
        self.state = state
        self.log_dir = log_dir
        # Batch tokens being worked: at most one session runs at a time.
        self.running: set[str] = set()
        self.task: asyncio.Task | None = None
        self.failing = False
        self.last_read: float | None = None
        self.threads: dict[str, None] = {}
        self.held = Hold()
        # What each running batch used up, and the batches whose agent has called a tool.
        self.spent: dict[str, Spent] = {}
        self.tools: set[str] = set()
        # Security triage waits until then after a session that never read its batch. In memory only.
        self.paused_until: float | None = None
        self.pause_strikes = 0
        self._zone = ZoneInfo(timezone)
        self._clock = clock

    def today(self) -> str:
        return datetime.fromtimestamp(self._clock(), self._zone).date().isoformat()

    def now(self) -> float:
        return self._clock()

    def used_today(self) -> int:
        """Sessions started today, of the daily cap."""
        return self.state.count if self.state.day == self.today() else 0

    async def poll(self, open_projects: set[str]) -> Selection:
        issues = await self.feed.issues()
        self.last_read = self._clock()
        self._forget({issue.ref for issue in issues if not issue.triaged})
        return select(
            issues,
            self.config,
            attempts=self.state.attempts,
            cooldowns=self.state.cooldowns,
            started_today=self.used_today(),
            open_projects=open_projects,
            now=self._clock(),
        )

    def _forget(self, untriaged: set[str]) -> None:
        """Drop what is kept about issues no longer waiting, so a deleted comment starts afresh."""
        self.state.attempts = {ref: n for ref, n in self.state.attempts.items() if ref in untriaged}
        self.state.gave_up = [ref for ref in self.state.gave_up if ref in untriaged]
        horizon = self._clock() - STATE_DAYS * 86400
        self.state.cooldowns = {name: when for name, when in self.state.cooldowns.items() if when >= horizon}
        self._expire_given_up()

    def _expire_given_up(self) -> None:
        """An issue given up on is tried again GIVE_UP_DAYS after its last attempt; with no time kept, at once."""
        cutoff = self._clock() - GIVE_UP_DAYS * 86400
        last = self.state.last_attempt
        for ref, count in list(self.state.attempts.items()):
            if count >= harness.security_triage.MAX_ATTEMPTS and last.get(ref, 0.0) < cutoff:
                del self.state.attempts[ref]
        self.state.gave_up = [ref for ref in self.state.gave_up if ref in self.state.attempts]
        self.state.last_attempt = {ref: when for ref, when in last.items() if ref in self.state.attempts}

    def hold(self, outage: str) -> str | None:
        """Work is waiting for an outage: remember since when; the notice, once, after HOLD_NOTICE_SECONDS."""
        if self.held.since is None:
            self.held.since = self._clock()
        self.held.by = outage
        if self.held.told or self._clock() - self.held.since < HOLD_NOTICE_SECONDS:
            return None
        self.held.told = True
        return f"Security triage has been held back for {HOLD_NOTICE_SECONDS // 3600} hours: {outage}"

    def unheld(self, started: bool = False) -> None:
        """Nothing is holding the work back now; once a session starts the notice may be given again."""
        self.held = Hold(told=self.held.told and not started)

    def mark(self, batch: Batch) -> None:
        """A batch is starting: counted first, so a session that dies still counts.

        What it used is kept, so a session that never read the batch can give it back (refund).
        """
        day = self.today()
        if self.state.day != day:
            self.state.day, self.state.count = day, 0
        self.spent[batch.token] = Spent(
            day=day,
            project=batch.project,
            cooldown=self.state.cooldowns.get(batch.project),
            attempts={issue.ref: self.state.attempts.get(issue.ref) for issue in batch.issues},
            last={issue.ref: self.state.last_attempt.get(issue.ref) for issue in batch.issues},
        )
        self.state.count += 1
        self.state.cooldowns[batch.project] = self._clock()
        for issue in batch.issues:
            self.state.attempts[issue.ref] = self.state.attempts.get(issue.ref, 0) + 1
            self.state.last_attempt[issue.ref] = self._clock()
        self.state.save()

    def refund(self, token: str) -> None:
        """Give back what a batch used: its attempts, its cooldown and its place in today's count."""
        spent = self.spent.pop(token, None)
        if spent is None:
            return
        if self.state.day == spent.day:
            self.state.count = max(0, self.state.count - 1)
        if spent.cooldown is None:
            self.state.cooldowns.pop(spent.project, None)
        else:
            self.state.cooldowns[spent.project] = spent.cooldown
        for ref, before in spent.attempts.items():
            if before is None:
                self.state.attempts.pop(ref, None)
            else:
                self.state.attempts[ref] = before
        for ref, before in spent.last.items():
            if before is None:
                self.state.last_attempt.pop(ref, None)
            else:
                self.state.last_attempt[ref] = before
        self.state.save()

    def read_batch(self, token: str) -> None:
        """A session called a tool, so it read its batch: it counts, and the pause ends."""
        self.spent.pop(token, None)
        self.pause_strikes = 0
        self.paused_until = None

    def pause(self, error: str) -> str:
        """A session never read its batch: no session starts for a while. Returns the hub notice."""
        self.pause_strikes += 1
        wait = min(PAUSE_MAX_SECONDS, PAUSE_SECONDS * 2 ** (self.pause_strikes - 1))
        self.paused_until = self._clock() + wait
        return f"Security triage paused until {self.paused_text()} after an error before it read its issues: {error}"

    def paused_text(self) -> str | None:
        """When the pause ends, in the site's time zone, or None when there is none."""
        if self.paused_until is None or self.paused_until <= self._clock():
            return None
        return datetime.fromtimestamp(self.paused_until, self._zone).strftime("%H:%M")

    def notices(self, found: Selection) -> list[str]:
        """What the hub should be told once: the cap holding urgent issues back, and issues given up on."""
        told = []
        if found.capped_urgent and self.state.cap_notice != self.today():
            self.state.cap_notice = self.today()
            told.append(
                f"Security triage has used its {self.config['daily_sessions']} sessions for today; "
                f"{len(found.capped_urgent)} urgent issue(s) wait for tomorrow: {', '.join(found.capped_urgent)}"
            )
        new = [ref for ref in found.gave_up if ref not in self.state.gave_up]
        if new:
            self.state.gave_up += new
            attempts = harness.security_triage.MAX_ATTEMPTS
            told.append(f"Security triage gave up after {attempts} sessions without a comment: {', '.join(new)}")
        if told:
            self.state.save()
        return told


def issue_links(issues: list[Issue], done: dict[str, str] | None = None) -> str:
    """Issues as links for the hub, to their triage comment where there is one. Titles are untrusted: left out."""
    return ", ".join(f"[{issue.ref}]({(done or {}).get(issue.ref) or issue.url})" for issue in issues)


class SecurityMixin:
    """The gateway's security sessions. Mixed into Gateway, which owns the chat, the slots and the sessions."""

    security: SecurityDesk | None
    tracker: Tracker
    # Agent sessions in use; Gateway owns the count.
    _live: int = 0

    async def _security_loop(self) -> None:
        assert self.security is not None  # noqa: S101 - started only with a security source
        while True:
            try:
                await self.security_poll_once()
            except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
                # A failed start must not end the polling; the attempt is already counted.
                log.exception("security triage poll failed")
            await asyncio.sleep(self.security.config["poll_seconds"])

    async def security_poll_once(self) -> None:
        desk = self.security
        assert desk is not None  # noqa: S101 - called only with a security source
        try:
            found = await desk.poll(self._security_projects(drill=False))
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("polling the security source failed")
            if not desk.failing:
                desk.failing = True
                await self._announce(f"The security source could not be read ({type(exc).__name__}).")
            return
        if desk.failing:
            desk.failing = False
            await self._announce("The security source is readable again.")
        for notice in desk.notices(found):
            await self._announce(notice)
        if found.batch is None:
            if self._worked_outage() is None:
                desk.unheld()
            return
        block = await self._security_block()
        if block is None:
            desk.unheld(started=True)
            desk.mark(found.batch)
            await self._start_security(found.batch)
        elif self._worked_outage() is None:
            desk.unheld()
        elif notice := desk.hold(block):
            await self._announce(notice)

    def _tracker_for(self, session: Session) -> Tracker:
        """The tracker a conversation's messages and images are copied to; a security one's is private only."""
        return PrivateOnly(self.tracker) if session.conv.origin == SECURITY else self.tracker

    async def _refuses_record(self, session: Session, state: dict[str, Any]) -> bool:
        """Whether a security conversation was pointed at a record in a repository not listed private."""
        if session.conv.origin != SECURITY:
            return False
        if self.tracker.is_private(state["id"]):
            # An update names the incident it was made in; the agent is never asked which.
            harness.security_triage.bind_batch(session.conv.triage_token, state["id"])
            return False
        session.last_problem = f"{state['id']} is not in a private repository"
        await self._say(session.place, f"This conversation does not follow {session.last_problem}.")
        return True

    def _security_projects(self, drill: bool) -> set[str]:
        """Projects that already have a security incident open."""
        return {
            s.conv.project
            for s in self.sessions.values()
            if s.conv.origin == SECURITY and s.conv.incident and s.conv.drill == drill
            if not s.conv.archived and not s.conv.ended
        }

    def _security_busy(self) -> tuple[str, Session | None] | None:
        """The work a security session waits for, and its conversation if it is an outage; None when there is none."""
        assert self.security is not None  # noqa: S101
        if self.security.running:
            return "another security triage is running", None
        outage = self._worked_outage()
        if outage is None:
            return None
        name = outage.conv.incident or "a conversation with no record yet"
        return f"an outage is being worked: {name}", outage

    def _worked_outage(self) -> Session | None:
        """The newest outage someone or something is working now; an open but quiet one holds nothing back.

        Being worked means a turn running or waiting, or activity within outage_quiet_minutes (homelabia#444:
        a record left open for days otherwise stopped security triage for all of them).
        """
        assert self.security is not None  # noqa: S101
        quiet = self.security.config["outage_quiet_minutes"] * 60
        now = time.time()
        worked = [
            s
            for s in self._open_sessions(drill=False)
            if s.busy or s.indicator is not None or not s.queue.empty() or now - s.conv.last_active < quiet
        ]
        return worked[-1] if worked else None

    async def _security_block(self) -> str | None:
        """Why a security session may not start now, or None: one running, an outage, or no slot left after it."""
        await self._expire_stalled()
        if self.security is not None and (until := self.security.paused_text()):
            return f"paused until {until}, after an error before it read its issues"
        busy = self._security_busy()
        if busy is not None:
            reason, outage = busy
            return f"{reason}{await self._conversation_link(outage)}" if outage else reason
        if self._question_room() and self._slots.locked():
            await self._reclaim(for_question=True)
        if not self._question_room() or self._slots.locked():
            return f"no agent session would be left free ({self._live} of {self.settings.max_sessions} in use)"
        return None

    async def _security_drill(self, channel: str, user: str, ref: str) -> None:
        """'/incident drill security owner/repo#N': the whole path on one drill issue, enabled or not."""
        desk = self.security
        where = Place(channel)
        if desk is None:
            await self.chat.tell(where, user, "This site has no security triage configured.")
            return
        try:
            issue = await desk.feed.drill_issue(ref)
        except harness.sre_common.SiteError as exc:
            await self.chat.tell(where, user, self._scrub(str(exc)))
            return
        reason = await self._security_block()
        if reason is not None:
            await self.chat.tell(where, user, self._scrub(f"The drill did not start: {reason}. Drill again later."))
            return
        # Not marked: a drill uses no cap, cooldown or attempt.
        await self._start_security(
            harness.security_triage.make_batch([issue], self._security_projects(drill=True), drill=True)
        )

    async def _start_security(self, batch: Batch) -> None:
        desk = self.security
        assert desk is not None  # noqa: S101
        desk.running.add(batch.token)
        try:
            harness.security_triage.write_batch(batch)
            if batch.urgent:
                await self._start_urgent(batch)
            else:
                desk.task = asyncio.create_task(self._run_quiet(batch))
        except Exception:
            desk.running.discard(batch.token)
            desk.spent.pop(batch.token, None)
            harness.security_triage.remove_batch(batch.token)
            raise

    # --- urgent: an unattended triage, with its own origin ------------------------------

    async def _start_urgent(self, batch: Batch) -> None:
        kind = "Drill: unattended security triage" if batch.drill else "Unattended security triage"
        posted = await self.chat.post(
            Place(self.settings.hub), self._scrub(f"{kind} of {batch.project} started: {issue_links(batch.issues)}")
        )
        await self._unattended(
            posted,
            prompts.security_message(batch),
            drill=batch.drill,
            started_by=SECURITY_NAME,
            token=batch.token,
            origin=SECURITY,
            project=batch.project,
        )

    def _resume_security(self) -> None:
        """After a restart: an urgent triage that had not opened its incident is told again; other batches close."""
        if self.security is None:
            return
        for session in self.sessions.values():
            conv = session.conv
            if conv.origin == SECURITY and conv.incident:
                harness.mark_security(conv.incident)
            if conv.origin != SECURITY:
                continue
            if conv.policy != "triage-only" or conv.incident or conv.ended:
                # Its turn is over, or was cut off after it opened its incident.
                harness.security_triage.close_batch(conv.triage_token, conv.incident)
                continue
            batch = harness.security_triage.read_batch(conv.triage_token)
            if batch is not None:
                self.security.running.add(conv.triage_token)
                session.queue.put_nowait(prompts.security_message(batch))
        self._prune_security()

    def _prune_security(self) -> None:
        """Remove batches nobody can use any more, and quiet sessions' logs past their retention.

        A conversation keeps its batch until its channel is archived, which is when its updates end. One with no
        incident has no channel, so its batch goes once nobody has worked there for STATE_DAYS.
        """
        desk = self.security
        if desk is None:
            return
        horizon = desk.now() - STATE_DAYS * 86400
        kept = {
            s.conv.triage_token
            for s in self.sessions.values()
            if s.conv.origin == SECURITY and not s.conv.archived
            if s.conv.incident or s.conv.last_active >= horizon
        }
        harness.security_triage.prune_batches(kept | desk.running)
        questions.prune(desk.log_dir)

    async def _after_security_turn(self, session: Session) -> None:
        """The first turn of an urgent triage is over, or never started: its right to submit ends.

        The batch stays, closed, for a responder's session to ask to update what was submitted (homelabia#402).
        """
        desk, conv = self.security, session.conv
        if desk is None or conv.triage_token not in desk.running:
            return
        batch = harness.security_triage.read_batch(conv.triage_token)
        done = harness.security_triage.submitted(conv.triage_token)
        desk.running.discard(conv.triage_token)
        notice = self._settle(conv.triage_token, None if conv.triage_token in desk.tools else session.last_problem)
        harness.security_triage.close_batch(conv.triage_token, conv.incident)
        # Parked rather than left idle: a message here resumes it, and the slot is free until then.
        session.release_after_turn = True
        left = [issue.ref for issue in batch.issues if issue.ref not in done] if batch else []
        if left:
            await self._say(session.place, f"No triage comment was left on: {', '.join(left)}")
        if not conv.incident:
            conv.ended = True
            self._save()
            await self._announce(
                f"Security triage of {conv.project} ended without opening its incident; "
                "a message in its thread resumes it."
            )
        if notice:
            await self._announce(notice)

    def _note_security_tool(self, session: Session) -> None:
        """An urgent triage's agent called a tool: it has read its batch."""
        if self.security is not None and session.conv.triage_token in self.security.running:
            self.security.tools.add(session.conv.triage_token)

    # --- quiet: one turn, comments only ---------------------------------------------------

    async def _run_quiet(self, batch: Batch) -> None:
        desk = self.security
        assert desk is not None  # noqa: S101
        error: str | None = None
        try:
            error = await self._quiet_turn(batch)
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("quiet security triage failed")
            error = type(exc).__name__
            self.note_turn(error)
        finally:
            done = harness.security_triage.submitted(batch.token)
            harness.security_triage.remove_batch(batch.token)
            desk.running.discard(batch.token)
        notice = self._settle(batch.token, error)
        await self._report_quiet(batch, done, error)
        if notice:
            await self._announce(notice)

    def _settle(self, token: str, error: str | None) -> str | None:
        """After a session's first turn: one that never read its batch gives it back and pauses; any other counts.

        Reading is calling a tool: the agent starts with one. The pause notice, if any, is returned.
        """
        desk = self.security
        assert desk is not None  # noqa: S101
        read = token in desk.tools
        desk.tools.discard(token)
        if token not in desk.spent:  # a drill uses no attempt, so it neither gives one back nor pauses the source
            return None
        if read:
            desk.read_batch(token)
            return None
        if error:
            desk.refund(token)
            return desk.pause(error)
        desk.spent.pop(token, None)
        return None

    async def _quiet_turn(self, batch: Batch) -> str | None:
        """Run the batch's one turn. Returns why it did not finish, or None."""
        assert self.security is not None  # noqa: S101
        qlog = questions.QuestionLog(self.security.log_dir, questions.new_id(), self._env_values)
        # Raises if it cannot be written: a triage that left no record is not run.
        qlog.asked(SECURITY_NAME, f"{batch.project}: {', '.join(issue.ref for issue in batch.issues)}")

        async def refuse(tool: str, tool_input: dict[str, Any], tool_use_id: str) -> PermissionAnswer:
            qlog.refused(tool, tool_input, tool_use_id)
            return PermissionAnswer(False, SECURITY_REFUSAL)

        error: str | None = None
        await self._slots.acquire()
        self._live += 1
        driver: AgentDriver | None = None
        try:
            driver = self._driver_factory(refuse, None, security=batch.token)
            async with asyncio.timeout(QUIET_LIMIT_SECONDS):
                await driver.start(None)
                self.check_limits()
                async for event in driver.turn(prompts.security_message(batch)):
                    # The agent's words are not posted: the hub line is built from what submit recorded.
                    if isinstance(event, ToolCall):
                        self.security.tools.add(batch.token)
                        qlog.attempt(event.name, event.input, event.tool_use_id)
                    elif isinstance(event, ToolOutput):
                        qlog.complete(event.tool_use_id, event.text, event.is_error)
                    elif isinstance(event, Limit):
                        self.note_limit(event)
                    elif isinstance(event, TurnEnd):
                        error = event.error
                        self.note_turn(error)
        except TimeoutError:
            error = f"stopped after {QUIET_LIMIT_SECONDS // 60} minutes"
            self.note_turn(error)
        finally:
            if driver is not None:
                with contextlib.suppress(Exception):
                    await driver.stop()
            self._live -= 1
            self._slots.release()
            self.check_limits()
            with contextlib.suppress(OSError):
                qlog.ended(error or "finished")
        return error

    async def _report_quiet(self, batch: Batch, done: dict[str, str], error: str | None) -> None:
        desk = self.security
        assert desk is not None  # noqa: S101
        commented = [issue for issue in batch.issues if issue.ref in done]
        line = f"{'Drill: security' if batch.drill else 'Security'} triage of {batch.project}: "
        line += f"{len(commented)} of {len(batch.issues)} issue(s) commented"
        if commented:
            line += f": {issue_links(commented, done)}"
        if error:
            line += f". It did not finish: {error}"
        posted = None
        with contextlib.suppress(Exception):
            posted = await self.chat.post(Place(self.settings.hub), self._scrub(line))
        if posted is not None:
            desk.threads[f"{posted.channel}:{posted.ts}"] = None
            while len(desk.threads) > THREADS_KEPT:
                desk.threads.pop(next(iter(desk.threads)))
        for session in list(self.sessions.values()):
            conv = session.conv
            same = conv.origin == SECURITY and conv.project == batch.project and conv.drill == batch.drill
            if same and conv.incident and not conv.archived and not conv.ended:
                await self._say(session.place, line)
