"""Warns before the agent's account reaches a usage limit (homelabia#700, ADR 0041).

The limits belong to the account, not to one incident, and reaching one stops every agent on it. They are checked
around agent work only, as an agent starts and after each turn, and never on a timer. The check runs beside the
work and never delays it. Each limit warns once at each level until it resets.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sre_gateway import harness
from sre_gateway.chat import Place, Posted
from sre_gateway.models import Limit, ModelChoice, reset_text

if TYPE_CHECKING:
    from sre_gateway.gateway import Session, Settings

log = logging.getLogger(__name__)

FILE = "limit-warnings.json"
# Percent used. A check that finds both passed says only the higher one.
LEVELS = (80, 95)
# What each provider calls a limit that is used up, and one it says is near.
USED_UP = frozenset({"rate-limited", "rejected"})
NEAR = frozenset({"allowed_warning"})
AGENT_NAMES = {"claude-code": "Claude Code", "opencode-go": "OpenCode Go", "pi": "Pi"}


def percent_used(limit: Limit) -> int | None:
    """Whole percent, rounded down: a limit is never said to be fuller than it is."""
    return None if limit.utilization is None else int(limit.utilization * 100 + 1e-6)


def level_of(limit: Limit) -> int:
    """The highest level this limit has passed; 0 for none."""
    if limit.status in USED_UP:
        return LEVELS[-1]
    used = percent_used(limit)
    if used is None:
        return LEVELS[0] if limit.status in NEAR else 0
    return max((level for level in LEVELS if used >= level), default=0)


def warning_text(agent: str, limit: Limit) -> str:
    used = percent_used(limit)
    if limit.status in USED_UP:
        said = "is used up"
    elif used is None:
        said = "is nearly used up"
    else:
        said = f"is {used}% used"
    resets = f" It resets {reset_text(limit.resets_at)}." if limit.resets_at else ""
    name = f"{AGENT_NAMES.get(agent, agent)}'s {limit.kind.replace('_', ' ')} limit"
    return f"{name} {said}.{resets} When a limit is used up, agents stop answering until it resets."


@dataclass
class LimitWarnings:
    """Which warnings have been sent, by agent and limit, kept on disk so that a restart does not repeat one."""

    path: Path
    sent: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> LimitWarnings:
        """What was sent before. A file that cannot be read is treated as empty: at worst a warning is repeated."""
        warnings = cls(path)
        try:
            for key, entry in json.loads(path.read_text(encoding="utf-8")).items():
                resets_at = entry.get("resets_at")
                warnings.sent[str(key)] = {
                    "level": int(entry["level"]),
                    "resets_at": None if resets_at is None else int(resets_at),
                }
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            log.warning("could not read which limit warnings were sent: %s", type(exc).__name__)
            warnings.sent.clear()
        return warnings

    def due(self, agent: str, limits: list[Limit], now: float) -> list[Limit]:
        """The limits to warn about now. Forgets what was sent for a limit that has since reset or fallen back."""
        found = []
        for limit in limits:
            if limit.resets_at is not None and limit.resets_at <= now:
                continue  # heard of before it reset: it says nothing of now
            key, level = f"{agent}:{limit.kind}", level_of(limit)
            entry = self.sent.get(key)
            if entry is not None:
                if level == 0 or (entry["resets_at"] is not None and entry["resets_at"] <= now):
                    del self.sent[key]
                    entry = None
                else:
                    entry["level"] = min(entry["level"], level)
            if level > (entry["level"] if entry else 0):
                found.append(limit)
        return found

    def mark(self, agent: str, limit: Limit) -> None:
        self.sent[f"{agent}:{limit.kind}"] = {"level": level_of(limit), "resets_at": limit.resets_at}

    def save(self) -> None:
        try:
            harness.private_files.write_private(self.path, json.dumps(self.sent, indent=2, sort_keys=True) + "\n")
        except OSError as exc:
            log.warning("could not save which limit warnings were sent: %s", type(exc).__name__)


class LimitWarningsMixin:
    """Mixed into Gateway, which owns the chat, the sessions and what a turn reported of the limits."""

    settings: Settings
    chat: Any
    # BackupMixin's: each agent's models, and what its turns reported of its limits.
    choice_of: Callable[[str], ModelChoice | None]
    limits_of: Callable[[str], dict[str, Limit]]
    limit_warnings: LimitWarnings
    _stopping: bool
    _limit_task: asyncio.Task | None = None
    # Who asked for the next check: a conversation, or None for work that has none.
    _limit_checks: list[Session | None]
    # Gateway's: posts, and gives None where it could not.
    _say: Callable[[Place, str], Awaitable[Posted | None]]

    def check_limits(self, session: Session | None = None) -> None:
        """Check the account's limits beside the work. A check asked for during another runs after it."""
        if self._stopping:
            return
        self._limit_checks.append(session)
        if self._limit_task is None or self._limit_task.done():
            self._limit_task = asyncio.create_task(self._run_limit_checks())

    async def _run_limit_checks(self) -> None:
        while self._limit_checks:
            # Each agent has its own account; work with no conversation is the gateway's own agent's.
            by_agent: dict[str, list[Session]] = {}
            for session in self._limit_checks:
                found = by_agent.setdefault((session.driver_agent if session else "") or self.settings.agent, [])
                if session is not None:
                    found.append(session)
            self._limit_checks.clear()
            for agent, sessions in by_agent.items():
                try:
                    await self._warn_of_limits(agent, sessions)
                except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
                    log.warning("could not check the account's limits: %s", type(exc).__name__)

    async def _warn_of_limits(self, agent: str, sessions: list[Session]) -> None:
        choice = self.choice_of(agent)
        if choice is not None and choice.reads_limits:
            limits = await choice.limits()
            if limits is None:
                return  # logged where it was read
        else:
            limits = list(self.limits_of(agent).values())
        before = json.dumps(self.limit_warnings.sent, sort_keys=True)
        for limit in self.limit_warnings.due(agent, limits, time.time()):
            text = warning_text(agent, limit)
            places = [Place(self.settings.hub), *self._incident_places(sessions)]
            posted = [await self._say(place, text) for place in places]
            if any(posted):  # else it is still due at the next check
                self.limit_warnings.mark(agent, limit)
        if json.dumps(self.limit_warnings.sent, sort_keys=True) != before:
            self.limit_warnings.save()

    def _incident_places(self, sessions: list[Session]) -> list[Place]:
        """Where these conversations are, if outside the main channel and still open."""
        found = (s.place for s in sessions if not s.conv.archived and not s.conv.ended)
        return list(dict.fromkeys(place for place in found if place.channel != self.settings.hub))
