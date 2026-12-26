"""What the gateway holds for each conversation, and its settings: plain data, no behaviour.

They live here, not in gateway.py, which has no room left; `sre_gateway.gateway` re-exports them.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from sre_gateway import questions
from sre_gateway.agent import AgentDriver, ToolCall, TurnEnd
from sre_gateway.attachments import Limits
from sre_gateway.chat import Place, Posted
from sre_gateway.indicator import Indicator
from sre_gateway.store import Conversation

if TYPE_CHECKING:
    from sre_gateway.auto_approve import ReadOnlyRules

QUESTION = "question"
# Where a security triage's conversation came from (ADR 0029).
SECURITY = "security"
# What a conversation's agent may do: an unattended triage only reads until a responder joins.
TRIAGE, CHAT = "triage-only", "chat"


@dataclass(frozen=True)
class Settings:  # pylint: disable=too-many-instance-attributes
    hub: str
    responders: frozenset[str]
    approvers: frozenset[str]
    approval_ttl: int
    idle_seconds: int
    max_sessions: int
    state_dir: Path
    agent: str = "claude-code"
    question_idle_seconds: int = 300
    timezone: str = "UTC"
    attachments: Limits = Limits()
    # incident.evidence_dir: a copy of each image posted for an incident goes to <evidence_dir>/<incident id>/.
    evidence_dir: Path | None = None
    timeline: bool = True  # the pinned timeline graphic (homelabia#450)
    charts: bool = True  # the live charts view (homelabia#477)
    tracker_responders: tuple[str, ...] = ()  # tracker logins trusted as timeline authors
    # Read-only shell commands run without asking (homelabia#656, ADR 0040); None: chat.auto_approve_reads off.
    read_only: ReadOnlyRules | None = None


class Relayed(str):
    """A message for the agent that no person wrote, such as a new alert. It never restarts a stopped agent."""

    __slots__ = ()


@dataclass
class Stop:
    """A responder's stop of the turn under way, from the request until the agent has stopped."""

    by: str
    # What the agent was doing, in words for people.
    doing: str
    # The calls not finished at the request, and any made after it.
    calls: dict[str, ToolCall]
    # Calls whose approval request was withdrawn.
    withdrawn: frozenset[str] = frozenset()
    # The result of each call that ended after the request: whether it was an error.
    ended: dict[str, bool] = field(default_factory=dict)
    # The agent did not end its turn when asked, so the turn was cancelled.
    forced: bool = False


@dataclass
class Session:  # pylint: disable=too-many-instance-attributes
    conv: Conversation
    queue: asyncio.Queue = field(default_factory=asyncio.Queue)
    driver: AgentDriver | None = None
    busy: bool = False
    busy_since: float = 0.0
    # Queued for a free agent slot.
    waiting: bool = False
    # A short name for people, where there is no incident id yet.
    sid: str = ""
    # The agent reported a problem in the turn under way.
    noticed: bool = False
    # The agent's last message in this turn that no approval request has linked to, and how many requests were made.
    last_text: Posted | None = None
    asks: int = 0
    last_problem: str | None = None
    calls: dict[str, ToolCall] = field(default_factory=dict)
    # The directory the agent's shell started in, and the calls that may have moved it since. A refused call never
    # ran, so it moves nothing, whether it is reported before or after its refusal (ADR 0040).
    shell_cwd: Path | None = None
    shell_moves: set[str] = field(default_factory=set)
    refused_calls: set[str] = field(default_factory=set)
    worker: asyncio.Task | None = None
    # The worker has taken a message and is not done with it: the agent is starting or working.
    handling: bool = False
    # The agent's turn, and the stop a responder has asked for.
    turn: asyncio.Task | None = None
    stopping: Stop | None = None
    release_after_turn: bool = False
    # Messages kept while the agent could not start; they go to it ahead of the next one.
    held: list[str] = field(default_factory=list)
    # The working and typing indicators, from the agent's start to the end of its turn.
    indicator: Indicator | None = None
    # A question's turns so far, and its log; an incident has neither.
    turns: int = 0
    # When the agent last finished a turn or started: the longest idle is reclaimed first.
    idle_since: float = 0.0
    qlog: questions.QuestionLog | None = None
    # The model the running agent was started on (None: the default), and how the turn under way ended.
    driver_model: str | None = None
    # Which agent the running driver is, so its session is recorded as its own even after a move.
    driver_agent: str = ""
    last_end: TurnEnd | None = None

    @property
    def shell_dir(self) -> Path | None:
        """The directory the shell is in, or None once a call may have moved it."""
        return None if self.shell_moves else self.shell_cwd

    @property
    def question(self) -> bool:
        return self.conv.policy == QUESTION

    @property
    def place(self) -> Place:
        return Place(self.conv.channel, self.conv.thread)


def channel_session(sessions: Mapping[str, Session], channel: str) -> Session | None:
    """The conversation that has this channel to itself."""
    for session in sessions.values():
        conv = session.conv
        if not conv.archived and conv.channel == channel and conv.thread is None and not session.question:
            return session
    return None


def session_by_id(sessions: Mapping[str, Session], wanted: str) -> Session | None:
    """The open conversation with this incident id or short id."""
    wanted = wanted.lower()
    for session in sessions.values():
        if session.conv.archived:
            continue
        if wanted in (session.sid.lower(), (session.conv.incident or "").lower()):
            return session
    return None


def open_sessions(sessions: Mapping[str, Session], drill: bool) -> list[Session]:
    """Conversations whose incident is still being worked, real or drill; never a security one (ADR 0029).

    One the agent has closed or dismissed is not, even while its channel waits for the archive sweep.
    """
    return [
        s
        for s in sessions.values()
        if not s.question and not s.conv.archived and not s.conv.ended and s.conv.drill == drill
        if s.conv.origin != SECURITY
    ]
