"""Which chat conversation belongs to which incident and agent session, kept across restarts."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from sre_gateway import harness


@dataclass
class Conversation:  # pylint: disable=too-many-instance-attributes  # a persisted record
    key: str
    channel: str
    thread: str | None = None
    incident: str | None = None
    session_id: str | None = None
    # Which gateway agent owns session_id; None for files saved before the field existed.
    session_agent: str | None = None
    drill: bool = False
    title: str = ""
    started_by: str = ""
    archived: bool = False
    # Started by the alert source rather than a person.
    auto: bool = False
    # 'triage-only' until a responder first speaks, then 'chat'; never back.
    policy: str = "chat"
    # A triage-only session's token: the harness scripts let it write only to the record it opened.
    triage_token: str = ""
    # The agent has closed or dismissed the incident; its channel stays until the archive sweep.
    ended: bool = False
    # 'security' for an urgent security triage (ADR 0029); anything else is outage work.
    origin: str = "outage"
    # A security triage's Dependency-Track project, so one project has one security incident.
    project: str = ""
    # When the agent last worked or was started (epoch seconds), across restarts.
    last_active: float = 0.0
    # The keys of the alerts an unattended triage with no record was given, so they can be triaged again if it
    # dies (homelabia#403). Never set for a drill.
    alerts: list[str] = field(default_factory=list)
    # The pinned timeline graphic (homelabia#450): its message, the file it shows, and whether the platform
    # refused an image block, so each update reposts instead of editing.
    timeline_ts: str = ""
    timeline_file: str = ""
    timeline_repost: bool = False
    # The live charts canvas shows the timeline graphic too (homelabia#483): the current file's link, and the
    # files it replaced, kept until the canvas has shown the new one (a deleted file shows as a 'deleted' card).
    timeline_link: str = ""
    timeline_stale: list[str] = field(default_factory=list)
    # The first message of the command thread (homelabia#720), in the incident's own channel; empty until one is made.
    command_thread: str = ""
    # The live charts view (homelabia#477, ADR 0032): the channel canvas the gateway made, or, once the platform
    # refused a canvas, the pinned message used instead; and where each image posted here can be seen.
    charts_canvas: str = ""
    charts_ts: str = ""
    charts_fallback: bool = False
    charts_titled: bool = False  # its title was set (homelabia#482): once, so a person's rename stays
    image_links: dict[str, str] = field(default_factory=dict)
    # A responder stopped the agent and nobody has written since: the note its next message starts with
    # (homelabia#721). While it is set, only a responder's message starts the agent.
    stopped: str = ""
    # The model this conversation runs on, chosen by a responder or by failover (homelabia#657, ADR 0041), and
    # the agent it belongs to; None runs the gateway default. Kept across restarts.
    model: str | None = None
    model_agent: str | None = None
    # The agent this conversation was moved to (homelabia#668, ADR 0043); empty for the gateway's own.
    agent: str = ""
    # The agent now running has none of the conversation: its next message says so. Cleared by a turn that worked.
    takeover: bool = False
    # Where the harness scripts were when an agent last worked here; empty for files saved before the field existed.
    scripts: str = ""
    # The open offer to continue on the backup agent, as [channel, message]; empty when there is none.
    offer: list[str] = field(default_factory=list)
    # Tokens and cost by model: {model: {"in", "out", "cost", "turns"}}.
    usage: dict[str, dict[str, float]] = field(default_factory=dict)

    @property
    def own_channel(self) -> bool:
        """An incident (or drill) with a channel to itself, not yet archived: never a hub thread or a question."""
        return bool(self.incident) and bool(self.channel) and self.thread is None and not self.archived

    def reset_for_agent(self, agent: str) -> bool:
        """Drop a session ID that belongs to another agent; return whether one was cleared."""
        if self.session_id and self.session_agent != agent:
            self.session_id = None
            self.session_agent = None
            return True
        return False

    def remember_session(self, session_id: str | None, agent: str) -> None:
        """Record the live session ID and the agent that owns it."""
        if session_id:
            self.session_id = session_id
            self.session_agent = agent


class Store:
    def __init__(self, path: Path):
        self.path = path

    def load(self) -> list[Conversation]:
        if not self.path.is_file():
            return []
        known = {f.name for f in fields(Conversation)}
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        return [Conversation(**{k: v for k, v in item.items() if k in known}) for item in raw.get("conversations", [])]

    def save(self, conversations: list[Conversation]) -> None:
        data = json.dumps({"v": 1, "conversations": [asdict(c) for c in conversations]}, indent=2) + "\n"
        harness.private_files.write_private(self.path, data)
