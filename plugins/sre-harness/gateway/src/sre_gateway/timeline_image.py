"""The pinned timeline graphic of an incident channel (homelabia#450, ADR 0030).

Each incident with a channel of its own gets one pinned message showing its
timeline graphic. It is redrawn when the agent opens or closes the incident,
changes its phase or adds a milestone, and the same message is edited to show
the new image, so nobody gets a new-message notification. Where the platform
will not show an uploaded image in a message the gateway posts, each update
posts the image as a new message, pins it and deletes the last one instead.

The model is built here, in the gateway, so its labels go through the
gateway's own scrub, which knows every token it holds. Only the drawing runs in
a separate process, which has matplotlib.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import shutil
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sre_gateway import harness
from sre_gateway.chat import ImageRefused, Place, Posted
from sre_gateway.store import Conversation

if TYPE_CHECKING:
    from sre_gateway.gateway import Session

log = logging.getLogger(__name__)

ENV = "SRE_GATEWAY_TIMELINE"
DRAW_SECONDS = 60

Drawer = Callable[[dict[str, Any]], Awaitable[bytes]]


class DrawFailed(Exception):
    """The drawing process failed; the message says how, without its output."""


def enabled(env: dict[str, str]) -> bool:
    """On unless SRE_GATEWAY_TIMELINE is 'off'."""
    return env.get(ENV, "").strip().lower() != "off"


async def draw_with_script(model: dict[str, Any]) -> bytes:
    """Draw a model with timeline_graphic.py in its own uv environment; the PNG's bytes."""
    uv = shutil.which("uv")
    if uv is None:
        raise DrawFailed("uv is not on PATH")
    with tempfile.TemporaryDirectory(prefix="sre-timeline-") as tmp:
        source, out = Path(tmp) / "model.json", Path(tmp) / "timeline.png"
        source.write_text(json.dumps(model), encoding="utf-8")
        script = harness.SCRIPTS / "timeline_graphic.py"
        process = await asyncio.create_subprocess_exec(
            uv, "run", "--quiet", "--script", str(script), "draw", "--model", str(source), "-o", str(out),
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
        )  # fmt: skip
        try:
            _out, err = await asyncio.wait_for(process.communicate(), DRAW_SECONDS)
        except TimeoutError as exc:
            process.kill()
            await process.wait()
            raise DrawFailed(f"drawing took over {DRAW_SECONDS}s") from exc
        if process.returncode != 0:
            log.warning("timeline_graphic.py draw failed: %s", err.decode(errors="replace")[-500:])
            raise DrawFailed(f"drawing exited {process.returncode}")
        return out.read_bytes()


@dataclass
class TimelineGraphic:  # pylint: disable=too-many-instance-attributes
    chat: Any
    scrub: Callable[[str], str]
    save: Callable[[], None]
    timezone: str = "UTC"
    # Tracker logins trusted as timeline authors, besides the repository's own members (timeline.fetch).
    responders: list[str] = field(default_factory=list)
    on: bool = True
    drawer: Drawer = draw_with_script
    # Whether the live charts canvas shows this conversation's graphic (homelabia#483): then a replaced file is
    # held for the canvas to release once it shows the new one, rather than deleted at once.
    holds: Callable[[Conversation], bool] = lambda _conv: False
    _locks: dict[str, asyncio.Lock] = field(default_factory=dict)
    # Redraws under way, kept so they are not garbage collected mid-flight.
    tasks: set[asyncio.Task] = field(default_factory=set)
    _pin_warned: bool = False

    def applies(self, conv: Conversation) -> bool:
        """Only an incident (or drill) in a channel of its own: never a hub thread or a question."""
        return self.on and bool(conv.incident) and bool(conv.channel) and conv.thread is None and not conv.archived

    async def refresh(self, conv: Conversation) -> str | None:
        """Redraw and show the graphic. Never raises: returns a problem for the gateway's status, or None."""
        if not self.applies(conv):
            return None
        lock = self._locks.setdefault(conv.channel, asyncio.Lock())
        async with lock:
            try:
                await self._refresh(conv)
            except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
                log.warning("could not update the timeline graphic of %s", conv.incident, exc_info=True)
                return f"updating the timeline graphic failed: {type(exc).__name__}"
        return None

    async def _model(self, conv: Conversation) -> dict[str, Any] | None:
        state = await asyncio.to_thread(harness.sre_common.read_incident_state, conv.incident)
        if state.get("auto"):
            # An unattended triage's record is private until it is promoted; promotion makes a new record.
            return None
        entries = await asyncio.to_thread(harness.timeline.fetch, state, self.responders)
        now = harness.sre_common.utc_now()
        return harness.timeline_graphic.build_model(state, entries, now, self.timezone, self.scrub)

    async def _refresh(self, conv: Conversation) -> None:
        model = await self._model(conv)
        if model is None:
            return
        data = await self.drawer(model)
        title = f"Timeline of {model['incident']}: {model['phase']}, {model['as_of']}"
        filename = f"timeline-{model['incident']}.png"
        place = Place(conv.channel)
        if conv.timeline_repost:
            await self._repost(conv, place, data, filename, title)
            return
        file_id = await self.chat.upload_image(data, filename, title)
        try:
            if conv.timeline_ts:
                await self.chat.update_image(Posted(conv.channel, conv.timeline_ts), file_id, title)
            else:
                posted = await self.chat.post_image(place, file_id, title)
                conv.timeline_ts = posted.ts
                self.save()
                await self._pin(posted)
        except ImageRefused:
            log.warning("the chat platform will not show an uploaded image in a message; reposting instead")
            await self._forget_file(file_id)
            conv.timeline_repost = True
            self.save()
            await self._repost(conv, place, data, filename, title)
            return
        except Exception:
            # The message may be gone (deleted by a person): post a new one next time.
            await self._forget_file(file_id)
            conv.timeline_ts = ""
            self.save()
            raise
        old, conv.timeline_file = conv.timeline_file, file_id
        await self._replaced(conv, old)

    async def _repost(self, conv: Conversation, place: Place, data: bytes, filename: str, title: str) -> None:
        """The fallback: post the image as a new message and pin it, then remove the last one."""
        old_ts, old_file = conv.timeline_ts, conv.timeline_file
        shared = await self.chat.share_image(place, data, filename, title)
        conv.timeline_file = shared.file_id
        conv.timeline_ts = shared.posted.ts if shared.posted else ""
        self.save()
        if shared.posted:
            await self._pin(shared.posted)
        if old_ts and old_ts != conv.timeline_ts:
            with contextlib.suppress(Exception):
                await self.chat.delete(Posted(conv.channel, old_ts))
        await self._replaced(conv, old_file)

    async def _replaced(self, conv: Conversation, old: str) -> None:
        """The new file is shown in the message: note its link, and hold or delete the one it replaced."""
        try:
            conv.timeline_link = await self.chat.image_link(conv.timeline_file) or ""
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            conv.timeline_link = ""
        if old and old != conv.timeline_file:
            if self.holds(conv):
                conv.timeline_stale.append(old)
            else:
                await self._forget_file(old)
        self.save()

    async def _pin(self, posted: Posted) -> None:
        try:
            await self.chat.pin(posted)
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            # Most likely the app lacks pins:write: the message stays, unpinned. Said once, not per update.
            if not self._pin_warned:
                self._pin_warned = True
                log.warning("could not pin the timeline graphic (does the app have pins:write?)", exc_info=True)

    async def _forget_file(self, file_id: str) -> None:
        try:
            await self.chat.delete_file(file_id)
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.info("could not delete an old timeline graphic file", exc_info=True)


def for_gateway(chat: Any, scrub: Callable[[str], str], save: Callable[[], None], settings: Any,
                drawer: Drawer | None = None) -> TimelineGraphic:  # fmt: skip
    """The gateway's graphic, from its settings (timezone, timeline, tracker_responders)."""
    return TimelineGraphic(
        chat=chat,
        scrub=scrub,
        save=save,
        timezone=settings.timezone,
        responders=list(settings.tracker_responders),
        on=settings.timeline,
        drawer=drawer or draw_with_script,
    )


class TimelineMixin:  # pylint: disable=too-few-public-methods
    """The gateway's side: start a redraw without holding up the agent's turn."""

    timeline_graphic: TimelineGraphic

    def _redraw(self, session: Session) -> None:
        """Update the incident's pinned timeline graphic in the background."""
        if not self.timeline_graphic.applies(session.conv):
            return

        async def run() -> None:
            problem = await self.timeline_graphic.refresh(session.conv)
            if problem:
                session.last_problem = problem
            # The live charts canvas shows the graphic on top, and releases the file it replaced (homelabia#483).
            self._refresh_charts(session)

        task = asyncio.create_task(run())
        self.timeline_graphic.tasks.add(task)
        task.add_done_callback(self.timeline_graphic.tasks.discard)
