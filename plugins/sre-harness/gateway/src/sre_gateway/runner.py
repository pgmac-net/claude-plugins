"""The alert source: what the gateway polls, and what it remembers between polls.

The rules for which problems start a triage live in the plugin's alerts.py, so
they can be run and tested without the gateway. This module adds the polling
side: fetching from the source off the event loop, the catalog index, and the
record of problems already triaged and services cooling down, kept across
restarts.
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Protocol

from sre_gateway import harness
from sre_gateway.store import write_private

Alert = harness.alerts.Alert
Selection = harness.alerts.Selection
Overview = harness.alerts.Overview
SEEN_DAYS = 7
# How long an alert waits before it is triaged again, by how many triages for it have died with no record:
# at once, then two hours, then four. Each dies after an hour, so tries land at about 0, 1, 4 and 9 hours, which
# outlasts a usage limit of a few hours. After the last it is given up on (homelabia#403).
RETRY_WAITS = (0, 2 * 3600, 4 * 3600)
MAX_RETRIES = len(RETRY_WAITS)


class AlertFeed(Protocol):
    async def problems(self) -> list[Alert]:
        """Every unhandled HARD problem the source reports now."""

    async def overview(self) -> Overview:
        """The same problems, with the handled ones counted."""

    def index(self) -> dict[str, list[tuple[str, int | None]]]:
        """Monitored host -> [(service ref, tier)] from the catalog."""


class NagiosFeed:
    """statusjson.cgi, read with the site's runner settings and the credentials from the environment."""

    def __init__(self, site_root: Path, doc: dict[str, Any], auth: tuple[str, str] | None):
        self._site_root = site_root
        self._doc = doc
        self._url = harness.alerts.status_url(doc)
        self._allow_http = harness.alerts.allow_http_hosts(doc)
        self._auth = auth
        self._index: dict[str, list[tuple[str, int | None]]] | None = None

    async def problems(self) -> list[Alert]:
        return (await self.overview()).unhandled

    async def overview(self) -> Overview:
        fetch = harness.alerts.fetch
        hosts = await asyncio.to_thread(fetch, self._url, "hostlist", self._auth, allow_http=self._allow_http)
        services = await asyncio.to_thread(fetch, self._url, "servicelist", self._auth, allow_http=self._allow_http)
        return harness.alerts.overview(hosts, services)

    def index(self) -> dict[str, list[tuple[str, int | None]]]:
        # Read once: the catalog changes by pull request, and the gateway restarts to pick up site changes.
        if self._index is None:
            self._index = harness.alerts.host_services(self._site_root, self._doc)
        return self._index


@dataclass
class RunnerSettings:
    enabled: bool
    tiers: list[int]
    poll_seconds: int
    max_auto_sessions: int
    cooldown_minutes: int
    min_state_age_seconds: int

    @classmethod
    def from_site(cls, doc: dict[str, Any]) -> RunnerSettings:
        values = harness.alerts.settings(doc)
        return cls(**{item.name: values[item.name] for item in fields(cls)})

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Release:
    """What became of the alerts of a triage that died with no record: each retry's number and when it is due,
    and the alerts given up on."""

    retry: dict[str, tuple[int, float]] = field(default_factory=dict)
    gave_up: list[str] = field(default_factory=list)


@dataclass
class RunnerState:
    """Problems already triaged (by key) and when each service's last triage started, kept on disk.

    'retries' holds, for an alert whose triage died with no record: how many have died ('failures'), when the next
    try is due ('ready', None once started, cancelled or given up) and the thread of the last one ('thread').
    """

    path: Path
    seen: dict[str, float] = field(default_factory=dict)
    cooldowns: dict[str, float] = field(default_factory=dict)
    retries: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> RunnerState:
        state = cls(path)
        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            state.seen = {str(k): float(v) for k, v in (raw.get("seen") or {}).items()}
            state.cooldowns = {str(k): float(v) for k, v in (raw.get("cooldowns") or {}).items()}
            state.retries = {str(k): dict(v) for k, v in (raw.get("retries") or {}).items()}
        return state

    def mark(self, alerts: list[Alert], now: float) -> None:
        for alert in alerts:
            self.seen[alert.key] = now
            for ref in alert.services:
                self.cooldowns[ref] = now
            if alert.key in self.retries:
                # Started, or relayed into an open incident: the retry is used up.
                self.retries[alert.key]["ready"] = None
        horizon = now - SEEN_DAYS * 86400
        self.seen = {key: when for key, when in self.seen.items() if when >= horizon}
        self.retries = {key: entry for key, entry in self.retries.items() if key in self.seen}
        self.save()

    def due(self, now: float) -> set[str]:
        """Alerts whose wait for another triage is over."""
        return {key for key, entry in self.retries.items() if entry["ready"] is not None and entry["ready"] <= now}

    def release(self, keys: list[str], thread: str, now: float) -> Release:
        """Triages for these alerts died with no record: plan the next try of each, or give up on it."""
        result = Release()
        for key in keys:
            entry = self.retries.setdefault(key, {"failures": 0, "ready": None, "thread": ""})
            entry["failures"] += 1
            if entry["failures"] > MAX_RETRIES:
                entry["ready"] = None
                result.gave_up.append(key)
                continue
            entry["ready"], entry["thread"] = now + RETRY_WAITS[entry["failures"] - 1], thread
            result.retry[key] = (entry["failures"], entry["ready"])
        if keys:
            self.save()
        return result

    def cancel(self, keys: list[str]) -> None:
        """A responder has taken the problem: no retry waits for these alerts."""
        pending = [self.retries[key] for key in keys if key in self.retries and self.retries[key]["ready"] is not None]
        for entry in pending:
            entry["ready"] = None
        if pending:
            self.save()

    def save(self) -> None:
        data = {"v": 1, "seen": self.seen, "cooldowns": self.cooldowns, "retries": self.retries}
        write_private(self.path, json.dumps(data, indent=2, sort_keys=True) + "\n")


class Runner:
    """Decides, each poll, which problems start a triage. Holds no chat or agent logic."""

    def __init__(self, settings: RunnerSettings, feed: AlertFeed, state: RunnerState, clock=time.time):
        self.settings = settings
        self.feed = feed
        self.state = state
        self._clock = clock
        # When the source was last read.
        self.last_read: float | None = None

    async def overview(self, starting: bool) -> tuple[Overview, dict[str, int]]:
        """Every problem now, and how triage stands for the unhandled ones. Reads only: nothing is marked."""
        found = await self.feed.overview()
        now = self._clock()
        due = self.state.due(now)
        counts = harness.alerts.triage_counts(
            found.unhandled,
            self.feed.index(),
            self.settings.as_dict(),
            seen=set(self.state.seen) - due,
            cooldowns=self.state.cooldowns if starting else {},
            now=now,
            due=frozenset(due),
        )
        return found, counts

    async def poll(self, starting: bool = True) -> Selection:
        """New qualifying problems. The cooldown only stops a new triage; with starting=False (an incident is
        open, so they are relayed into it) it does not apply."""
        alerts = await self.feed.problems()
        self.last_read = self._clock()
        cooldowns = self.state.cooldowns if starting else {}
        now = self._clock()
        due = self.state.due(now)
        return harness.alerts.select(
            alerts,
            self.feed.index(),
            self.settings.as_dict(),
            seen=set(self.state.seen) - due,
            cooldowns=cooldowns,
            now=now,
            due=frozenset(due),
        )

    def now(self) -> float:
        return self._clock()

    def release(self, keys: list[str], thread: str) -> Release:
        """The triage these alerts were given to died with no record."""
        return self.state.release(keys, thread, self._clock())

    def cancel(self, keys: list[str]) -> None:
        self.state.cancel(keys)

    def retry_of(self, key: str) -> tuple[int, str] | None:
        """(how many triages for this alert have died, the thread of the last) while a retry is about to start."""
        entry = self.state.retries.get(key)
        return (entry["failures"], entry["thread"]) if entry and entry["ready"] is not None else None

    def drill(self, target: str, text: str) -> Alert:
        """A made-up problem for a drill: any tier, no cooldown, never recorded as seen."""
        host, _, check = target.partition("/")
        services = tuple(sorted({ref for ref, _tier in self.feed.index().get(host, [])}))
        return Alert(host, check or None, "CRITICAL", text or "drill: simulated alert", int(self._clock()), services)

    def mark(self, alerts: list[Alert]) -> None:
        self.state.mark(alerts, self._clock())
