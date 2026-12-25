"""The incident tracker, as the gateway uses it: copy a chat message to the issue, add an entry to the timeline,
ask whether it is closed."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Protocol

from sre_gateway import harness

Summary = harness.incident_summary.Summary
GH_SECONDS = 10


class Tracker(Protocol):
    async def comment(self, incident: str, body: str) -> None: ...

    async def entry(self, incident: str, entry_type: str, text: str, timezone: str) -> None: ...

    async def is_closed(self, incident: str) -> bool: ...

    def is_private(self, incident: str) -> bool: ...

    async def summary(self) -> Summary: ...


class PublicRecord(Exception):
    """A security conversation's record is in a repository the site does not list as private."""


class PrivateOnly:
    """A tracker that refuses to write to a record in any repository not listed private (ADR 0029).

    The scripts' own check runs in the agent's process; the gateway copies messages and images from its own.
    """

    def __init__(self, tracker: Tracker):
        self._tracker = tracker

    async def comment(self, incident: str, body: str) -> None:
        if not self._tracker.is_private(incident):
            raise PublicRecord(incident)
        await self._tracker.comment(incident, body)

    async def entry(self, incident: str, entry_type: str, text: str, timezone: str) -> None:
        if not self._tracker.is_private(incident):
            raise PublicRecord(incident)
        await self._tracker.entry(incident, entry_type, text, timezone)

    async def is_closed(self, incident: str) -> bool:
        return await self._tracker.is_closed(incident)

    def is_private(self, incident: str) -> bool:
        return self._tracker.is_private(incident)

    async def summary(self) -> Summary:
        return await self._tracker.summary()


class GhTracker:
    """The tracking issue on the code host, through the gh CLI the harness already uses."""

    def __init__(self, doc: dict[str, Any]):
        self._doc = doc

    async def comment(self, incident: str, body: str) -> None:
        """Post a comment that is never a timeline entry: it carries chat text, and our markers are trusted."""
        repo, number = harness.sre_common.split_incident_id(incident, self._doc)
        await asyncio.to_thread(
            harness.sre_common.run_gh,
            ["issue", "comment", str(number), "--repo", repo, "--body-file", "-"],
            harness.timeline.defuse(body),
            60,
        )

    async def entry(self, incident: str, entry_type: str, text: str, timezone: str) -> None:
        """Add a typed entry to the timeline, dated now and pinned to the audit log.

        The marker is written here, from the type alone, so no caller can hand one in: 'text' only ever follows
        it. comment is for everything else.
        """
        if entry_type not in harness.timeline.TYPES:
            raise ValueError(f"no timeline entry has the type {entry_type!r}")
        now = harness.sre_common.utc_now()
        body = harness.timeline.render(entry_type, text, now, timezone, harness.audit_hook.head(incident))
        repo, number = harness.sre_common.split_incident_id(incident, self._doc)
        await asyncio.to_thread(
            harness.sre_common.run_gh,
            ["issue", "comment", str(number), "--repo", repo, "--body-file", "-"],
            body,
            60,
        )

    async def is_closed(self, incident: str) -> bool:
        repo, number = harness.sre_common.split_incident_id(incident, self._doc)
        out = await asyncio.to_thread(
            harness.sre_common.run_gh, ["issue", "view", str(number), "--repo", repo, "--json", "state"], None, 60
        )
        return json.loads(out).get("state") == "CLOSED"

    def is_private(self, incident: str) -> bool:
        """Whether the record's repository is one the site lists as private. Unknown is not."""
        alias = incident.rpartition("-")[0]
        return (self._doc.get("repos", {}).get(alias) or {}).get("visibility") == "private"

    async def summary(self) -> Summary:
        """Every incident record a status shows."""
        now = harness.sre_common.utc_now()
        return await asyncio.to_thread(harness.incident_summary.fetch, self._doc, now, GH_SECONDS)
