"""What '/sre status' says, built from plain facts (homelabia#397).

No agent, no chat and no network here: desk.py gathers the facts, this turns them
into Markdown. Text that came from elsewhere (titles, check names, errors) is
flattened to one line and loses the characters that could format or link.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from sre_gateway import harness

Overview = harness.alerts.Overview
Record = harness.incident_summary.Record
Summary = harness.incident_summary.Summary

ALERT_LINES = 10
INCIDENT_LINES = 15
MODEL_LINES = 15
ERROR_LIMIT = 200
KINDS = {
    "incident": "Incident",
    "triage": "Unattended triage",
    "security": "Security incident",
    "drill": "Drill",
}
HEADLINE_KINDS = {"incident": "incident", "triage": "triage", "security": "security incident"}
TRIAGE_WORDS = {
    "triaged": "already triaged",
    "next": "next to be triaged",
    "cooling": "cooling down",
    "recent": "too recent",
    "unclaimed": "not on a triaged service",
}
AGENT_WORDS = {"approval": "waiting for approval", "waiting": "waiting for a free agent"}


@dataclass
class Alerts:
    """The alert source now, or why it could not be read."""

    overview: Overview | None
    triage: dict[str, int]
    error: str | None = None
    last_read: float | None = None


@dataclass
class Incidents:
    """The incident records now; or why they could not be read, and the conversations the gateway knows."""

    summary: Summary | None
    error: str | None = None
    known: list[str] = field(default_factory=list)


@dataclass
class AgentLine:
    """One agent session, as a person would look for it. 'id' is what /sre release takes; empty if it cannot."""

    id: str
    what: str
    state: str  # starting, waiting (for a slot), working, approval or idle
    seconds: float | None = None
    parks_at: datetime | None = None
    releasable: bool = False
    reclaimable: bool = False
    model: str = ""  # the model it runs on (homelabia#657); empty when not known
    next_model: str = ""  # the model it moves to when its turn ends, if another was chosen meanwhile


@dataclass
class ModelLine:
    """An open conversation that is not simply on the gateway's default model (homelabia#724)."""

    id: str
    model: str
    state: str  # as an agent's, or stopped: its next message starts it on this model
    next_model: str = ""


@dataclass
class Models:
    """The gateway's default model, empty for its agent's own; its fallbacks; who runs on another."""

    agent: str
    default: str
    fallbacks: list[str] = field(default_factory=list)
    others: list[ModelLine] = field(default_factory=list)


@dataclass
class Security:
    enabled: bool
    cap: int
    used: int = 0
    running: list[str] = field(default_factory=list)
    gave_up: list[str] = field(default_factory=list)
    block: str | None = None
    held: str | None = None
    paused: str | None = None


@dataclass
class Health:
    version: str
    uptime: float
    sources: dict[str, str] = field(default_factory=dict)
    last_ok: float | None = None
    last_error: tuple[float, str] | None = None


@dataclass
class Facts:  # pylint: disable=too-many-instance-attributes
    now: datetime
    timezone: str
    max_sessions: int
    live: int
    waiting: int
    agents: list[AgentLine]
    alerts: Alerts | None
    incidents: Incidents
    security: Security | None
    question_block: str | None
    health: Health
    models: Models | None = None
    # What remains of each account's usage, one text for each agent.
    usage: list[str] = field(default_factory=list)


def duration(seconds: float) -> str:
    """'45s', '12m 0s', '2h 5m' or '3d 4h'."""
    left = max(0, int(seconds))
    days, left = divmod(left, 86400)
    hours, left = divmod(left, 3600)
    minutes, left = divmod(left, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m {left}s" if minutes else f"{left}s"


def plain(text: str) -> str:
    """One line of text from elsewhere, without what could format or link it."""
    return " ".join(text.translate(str.maketrans("[]", "()", "`*~|")).split())


def code(text: str) -> str:
    """Text from elsewhere in a code span it cannot leave."""
    return f"`{' '.join(text.replace('`', chr(39)).split())}`"


def running_on(model: str, next_model: str) -> str:
    """The model something runs on, and the one it moves to if another was chosen during its turn."""
    return f"{code(model)} now, {code(next_model)} from its next turn" if next_model else code(model)


def count(number: int, word: str) -> str:
    return f"{number} {word}{'' if number == 1 else 's'}"


def _counts(items: list[str]) -> str:
    ranked = sorted(Counter(items).items(), key=lambda item: (-item[1], item[0]))
    return ", ".join(f"{number} {name}" for name, number in ranked)


def _joined(lines: list[str]) -> str:
    """Lines as Markdown: a list is closed with a blank line, or the text after it would join its last item."""
    out: list[str] = []
    for line in lines:
        if out and out[-1].startswith("- ") and line and not line.startswith("- "):
            out.append("")
        out.append(line)
    return "\n".join(out)


class _Writer:
    """The parts of one status, sharing its time and time zone."""

    def __init__(self, facts: Facts):
        self.facts = facts
        self._zone = ZoneInfo(facts.timezone)

    def stamp(self, when: datetime | float) -> str:
        moment = when if isinstance(when, datetime) else datetime.fromtimestamp(when, UTC)
        return moment.astimezone(self._zone).strftime("%Y-%m-%d %H:%M %Z")

    def clock(self, when: datetime | float) -> str:
        return self.stamp(when).split(" ", 1)[1]

    def headline(self) -> str:
        facts, parts = self.facts, []
        if facts.alerts is not None:
            found = facts.alerts.overview
            parts.append("alerts unknown" if found is None else f"{count(len(found.unhandled), 'unhandled alert')}")
        summary = facts.incidents.summary
        if summary is None:
            parts.append("incidents unknown")
        else:
            active = Counter(record.kind for record in summary.records if record.state == "active")
            for kind, word in HEADLINE_KINDS.items():
                if active[kind] or kind == "incident":
                    parts.append(count(active[kind], f"active {word}"))
        parts.append(f"{facts.live} of {facts.max_sessions} agents in use")
        return f"**{' · '.join(parts)}**"

    def alerts(self) -> list[str]:
        section, lines = self.facts.alerts, ["### Alerts"]
        if section is None:
            return [*lines, "No alert source is configured."]
        if section.overview is None:
            last = f"last read at {self.clock(section.last_read)}" if section.last_read else "not read since restart"
            return [*lines, f"The alert source could not be read ({plain(section.error or 'error')}); {last}."]
        found = section.overview
        if found.unhandled:
            lines.append(
                f"{len(found.unhandled)} unhandled ({_counts([a.state for a in found.unhandled])}), oldest first:"
            )
            for alert in found.unhandled[:ALERT_LINES]:
                age = duration(self.facts.now.timestamp() - alert.since)
                lines.append(f"- {code(alert.target)} {alert.state}, {age}")
            if len(found.unhandled) > ALERT_LINES:
                lines.append(f"- +{len(found.unhandled) - ALERT_LINES} more")
        else:
            lines.append("No unhandled alerts.")
        handled = [
            f"{number} {word}"
            for number, word in (
                (found.acknowledged, "acknowledged"),
                (found.downtime, "in downtime"),
                (found.muted, "with notifications off"),
            )
            if number
        ]
        if handled:
            lines.append(f"Handled: {', '.join(handled)}")
        triage = [f"{section.triage[key]} {word}" for key, word in TRIAGE_WORDS.items() if section.triage.get(key)]
        if triage:
            lines.append(f"Triage: {', '.join(triage)}")
        return lines

    def _incident(self, record: Record) -> str:
        facts = " ".join(part for part in (record.severity, plain(record.phase)) if part)
        ran = record.run_seconds(self.facts.now)
        if record.state == "active":
            run = f"running {duration(ran or 0)}"
        else:
            run = "run time not recorded" if ran is None else f"ran {duration(ran)}"
        started = f"started {self.stamp(record.started)}, {run}"
        return f"- [{record.id}]({record.url}) {facts}: {plain(record.title)} ({started})"

    def _state(self, name: str, records: list[Record], phases: bool = False) -> list[str]:
        if not records:
            return []
        split = f" ({_counts([plain(record.phase) for record in records])})" if phases else ""
        lines = [f"{name}: {len(records)}{split}", *(self._incident(record) for record in records[:INCIDENT_LINES])]
        if len(records) > INCIDENT_LINES:
            lines.append(f"- +{len(records) - INCIDENT_LINES} more")
        return lines

    def incidents(self) -> list[str]:
        section, lines = self.facts.incidents, ["### Incidents"]
        if section.summary is None:
            lines.append(
                f"The incident records could not be read ({plain(section.error or 'error')}). "
                "Conversations the gateway knows:"
            )
            return [*lines, *(f"- {plain(item)}" for item in section.known or ["none"])]
        records = section.summary.records
        if not any(record.state != "closed" for record in records):
            lines.append("No open incidents.")
        for kind, name in KINDS.items():
            mine = [record for record in records if record.kind == kind]
            if not mine:
                continue
            closed = [record for record in mine if record.state == "closed"]
            lines += ["", f"**{name}**"]
            lines += self._state("Active", [r for r in mine if r.state == "active"], phases=True)
            lines += self._state("Awaiting close", [r for r in mine if r.state == "awaiting"])
            if closed:
                dismissed = sum(1 for record in closed if record.dismissed)
                split = f" ({dismissed} dismissed, {len(closed) - dismissed} other)" if kind == "triage" else ""
                days = harness.incident_summary.CLOSED_DAYS
                lines.append(f"Closed in {days} days: {len(closed)}{split}")
        if section.summary.truncated:
            lines += ["", "A list was cut short: there may be more."]
        return lines

    def security(self) -> list[str]:
        section = self.facts.security
        if section is None:
            return []
        state = "Enabled" if section.enabled else "Disabled"
        lines = ["### Security triage", f"{state}; {section.used} of {section.cap} sessions used today"]
        if section.running:
            lines.append(f"Running: {', '.join(plain(project) for project in section.running)}")
        if section.held:
            lines.append(f"Held back: {plain(section.held)}")
        if section.paused:
            lines.append(f"Paused until {plain(section.paused)}, after an error before it read its issues")
        if section.gave_up:
            lines.append(f"Given up on: {', '.join(plain(ref) for ref in section.gave_up)}")
        return lines

    @staticmethod
    def _agent(line: AgentLine) -> str:
        name = f"{code(line.id)} {plain(line.what)}" if line.id else plain(line.what)
        spent = "" if line.seconds is None else f" for {duration(line.seconds)}"
        model = f", on {running_on(line.model, line.next_model)}" if line.model else ""
        return f"- {name}: {AGENT_WORDS.get(line.state, line.state)}{spent}{model}"

    def _hints(self, line: AgentLine) -> str | None:
        name = code(line.id) if line.id else plain(line.what)
        if line.state == "approval":
            return f"answer the approval request for {name}"
        if line.state == "working":
            return f"{name} frees its agent when its turn ends"
        if line.state != "idle":
            return None
        parts = []
        if line.reclaimable:
            parts.append("is stopped automatically when incident work needs it")
        elif line.parks_at is not None:
            parts.append(f"stops at {self.clock(line.parks_at)} if nobody writes")
        if line.releasable and line.id:
            parts.append(f"{code('/sre release ' + line.id)} frees it now")
        return f"{name} is idle: {'; '.join(parts)}" if parts else None

    def agents(self) -> list[str]:
        facts = self.facts
        free = max(0, facts.max_sessions - facts.live)
        queue = f", {facts.waiting} waiting for one" if facts.waiting else ""
        lines = ["### Agents", f"{facts.live} of {facts.max_sessions} in use, {free} free{queue}"]
        lines += [self._agent(line) for line in facts.agents]
        block = facts.question_block
        lines.append(f"A question cannot start: {plain(block)}." if block else "A question could start now.")
        if facts.security is not None:
            block = facts.security.block
            can = "A security triage could start now."
            lines.append(f"A security triage cannot start: {plain(block)}." if block else can)
        if facts.question_block or facts.waiting or not free:
            hints = [hint for hint in (self._hints(line) for line in facts.agents) if hint]
            if hints:
                lines += ["To free an agent:", *(f"- {hint}" for hint in hints)]
        return lines

    def models(self, shown: str | None) -> list[str]:
        """The models in use. 'shown' is the rest of a shared page: a conversation it does not name is only counted."""
        section = self.facts.models
        if section is None:
            return []
        default = f"{code(section.default)} ({section.agent})" if section.default else f"{section.agent}'s own"
        others = section.others
        rest = " and every conversation not listed here" if others else " and every conversation"
        lines = ["### Models", f"Default: {default}, for questions, security triages{rest}"]
        if section.fallbacks:
            lines.append(f"Failover order: {', '.join(code(model) for model in section.fallbacks)}")
        if not others:
            return lines
        named = others if shown is None else [line for line in others if _names(shown, line.id)]
        lines.append("Not on the default:")
        for line in named[:MODEL_LINES]:
            state = AGENT_WORDS.get(line.state, line.state)
            lines.append(f"- {code(line.id)}: {running_on(line.model, line.next_model)}, {state}")
        if len(named) > MODEL_LINES:
            lines.append(f"- +{len(named) - MODEL_LINES} more")
        if len(named) < len(others):
            hidden = count(len(others) - len(named), "conversation")
            lines.append(f"- {hidden} not named in a shared status")
        return lines

    def usage(self) -> list[str]:
        texts = self.facts.usage
        return ["### Provider usage", *(line for text in texts for line in text.splitlines())] if texts else []

    def health(self) -> list[str]:
        health, none = self.facts.health, "none since restart"
        lines = ["### Health", f"Gateway {health.version}, up {duration(health.uptime)}"]
        lines += [f"{name}: {state}" for name, state in health.sources.items()]
        done = self.stamp(health.last_ok) if health.last_ok is not None else none
        lines.append(f"Last agent turn that finished: {done}")
        failed = none
        if health.last_error is not None:
            when, error = health.last_error
            failed = f"{self.stamp(when)}, {plain(error)[:ERROR_LIMIT]}"
        lines.append(f"Last agent error: {failed}")
        return lines


def _names(text: str, wanted: str) -> bool:
    return re.search(rf"(?<![\w-]){re.escape(wanted)}(?![\w-])", text) is not None


def render(facts: Facts, shared: bool = False) -> str:
    """The whole status as Markdown, headline first. A shared one is read by the whole hub."""
    writer = _Writer(facts)
    parts = [[writer.headline()], writer.alerts(), writer.incidents(), writer.security()]
    parts += [writer.agents(), writer.health()]
    elsewhere = "\n".join(line for part in parts for line in part) if shared else None
    parts[-1:-1] = [writer.models(elsewhere), writer.usage()]
    return "\n\n".join(_joined(part) for part in parts if part)
