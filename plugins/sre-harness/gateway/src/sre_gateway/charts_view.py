"""The live charts view of an incident channel (homelabia#477, ADR 0032).

Each incident with a channel of its own gets, once its first chart is kept, a
view of every chart drawn and image posted so far: how each was made, where it
came from, what it shows and what was concluded. It lives in the channel's
canvas, rewritten whole when the agent draws or notes a chart or the gateway
posts an image. Where the platform will not let the gateway make or write that
canvas, the channel gets one pinned message edited in place instead, for good.

The text is built here, in the gateway, from the chart records the harness
keeps, and every field goes through the gateway's own scrub: a field the scrub
would change at all is shown as [redacted], never half masked. No backend or
proxy URL is shown. The full, unredacted page is still written at audit commit
(ADR 0031).
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sre_gateway import harness
from sre_gateway.chat import CanvasGone, CanvasRefused, Place, Posted
from sre_gateway.store import Conversation

if TYPE_CHECKING:
    from sre_gateway.gateway import Session

log = logging.getLogger(__name__)

ENV = "SRE_GATEWAY_CHARTS"
# The fallback message is one markdown block: Slack's limit is 12,000 characters, with room for the note.
MESSAGE_LIMIT = 11_000
REDACTED = "[redacted]"
SOURCE_KINDS = {"prom": "Prometheus", "nagios": "nagiosgraph"}
MAX_LINKS = 500
# What Slack would turn into a link on its own: a scheme URL, or a www. address.
URL_LIKE = re.compile(r"((?:[a-z][a-z0-9+.-]*://|www\.)[^\s`'\"<>‹›]*[^\s`'\"<>‹›.,;:!?)\]])", re.IGNORECASE)
STATED = " (as the agent stated it)"


def enabled(env: dict[str, str]) -> bool:
    """On unless SRE_GATEWAY_CHARTS is 'off'."""
    return env.get(ENV, "").strip().lower() != "off"


def _shown(text: str, scrub: Callable[[str], str]) -> str:
    """Agent or site text as the view shows it: inert, and whole or not at all.

    Slack links a bare URL by itself, in a canvas and in a markdown block, past the gateway's link allowlist;
    so any URL-like run is shown as code, which Slack leaves as text. The only link in the view is the
    gateway's own, to a posted image.
    """
    flat = " ".join(str(text).split())
    if scrub(flat) != flat:
        return harness.chart_records.md(REDACTED)
    parts = URL_LIKE.split(_no_angle_brackets(flat))
    # split() with one group alternates text, URL, text, ...
    return "".join(
        harness.chart_records.code(part) if odd else harness.chart_records.md(part)
        for odd, part in ((index % 2 == 1, part) for index, part in enumerate(parts))
        if part
    )


def _code(text: str, scrub: Callable[[str], str]) -> str:
    flat = " ".join(str(text).split())
    if scrub(flat) != flat:
        return harness.chart_records.md(REDACTED)
    return harness.chart_records.code(_no_angle_brackets(flat))


def _no_angle_brackets(text: str) -> str:
    """Slack reads <...> as a mention, a link or a date wherever it is, code spans included; so no agent or
    site text in the view keeps a raw < or >. Lookalikes show instead; the charts page keeps the exact text."""
    return text.replace("<", "‹").replace(">", "›")


def _posted(record: dict[str, Any], links: dict[str, str]) -> str:
    if not record["shown"]:
        return "no"
    link = links.get(record["sha256"], "")
    return f"[yes, see the image]({link})" if _linkable(link) else "yes"


def _linkable(link: str) -> bool:
    """Only the platform's own https link, and nothing in it that could end the Markdown link early."""
    return link.startswith("https://") and not any(char in link for char in "()<>[] \n")


def _made(record: dict[str, Any], scrub: Callable[[str], str]) -> str:
    """chart.py's own redraw command; for an image made another way, the commands as the agent stated them."""
    drawn = record.get("kind") in harness.chart_records.DRAWN_KINDS
    if record.get("how"):
        return _code(record["how"], scrub) + ("" if drawn else STATED)
    return "not recorded" if drawn else "not stated"


def _from(record: dict[str, Any], scrub: Callable[[str], str]) -> str:
    """A drawn chart names its source kind only, never a URL; another image says what the agent stated."""
    if record.get("kind") in SOURCE_KINDS:
        return SOURCE_KINDS[record["kind"]]
    return _shown(record["source"], scrub) + STATED if record.get("source") else "not stated"


def _title(incident_id: str, drill: bool) -> str:
    return f"Charts: {incident_id}" + (" (DRILL)" if drill else "")


def _entry(number: int, record: dict[str, Any], links: dict[str, str], timezone: str, scrub: Callable) -> str:
    sha = harness.chart_records.code(record["sha256"][:8])
    title = _shown(record["title"], scrub) if record.get("title") else f"image {sha}"
    when = record.get("drawn_at") or record.get("seen_at")
    lines = [
        f"## {number}\\. {title}" + (f" · {sha}" if record.get("title") else ""),
        "",
        f"- **When:** {harness.chart_records.when(when, timezone)}",
        f"- **Posted:** {_posted(record, links)}",
        f"- **How it was made:** {_made(record, scrub)}",
        f"- **Source:** {_from(record, scrub)}",
        "",
        f"**What it shows:** {_shown(record['shows'], scrub) if record.get('shows') else '_not described_'}",
        "",
        f"**Conclusion:** {_shown(record['conclusion'], scrub) if record.get('conclusion') else '_none recorded_'}",
        "",
    ]
    return "\n".join(lines)


def _head(incident_id: str, found: list[dict[str, Any]], drill: bool, timeline: str | None) -> list[str]:
    shown = sum(1 for record in found if record["shown"])
    undescribed = sum(1 for record in found if not record.get("shows"))
    head = [] if timeline is not None else [f"# {_title(incident_id, drill)}", ""]
    head += [
        "_Live: updated as charts are drawn, noted and posted. The full page is committed with the audit log._",
        "",
    ]
    if timeline and _linkable(timeline):
        head += [f"![{harness.chart_records.md(f'Timeline of {incident_id}')}]({timeline})", ""]
    if found:
        head.append(
            f"{len(found)} chart(s): {shown} posted here, {len(found) - shown} not posted; {undescribed} not described."
        )
    else:
        head.append("No charts yet.")
    head.append("")
    return head


def render(  # noqa: PLR0913  pylint: disable=too-many-arguments
    incident_id: str,
    found: list[dict[str, Any]],
    links: dict[str, str],
    timezone: str,
    scrub: Callable[[str], str],
    *,
    drill: bool = False,
    limit: int | None = None,
    timeline: str | None = None,
) -> str:
    """The view's Markdown. With a limit, the oldest entries are left out until it fits, and it says so.

    The canvas (timeline given, even empty) has no heading, since its title names it, and starts with the
    timeline graphic when there is one. The fallback message (timeline None) keeps its heading.
    """
    head = _head(incident_id, found, drill, timeline)
    entries = [_entry(number, record, links, timezone, scrub) for number, record in enumerate(found, start=1)]
    text = "\n".join(head) + "\n".join(entries)
    if limit is None or len(text) <= limit:
        return text.rstrip() + "\n"
    kept: list[str] = []
    for entry in reversed(entries):
        note = f"_{len(entries) - len(kept) - 1} earlier chart(s) are not shown here: run chart.py list._\n\n"
        if len("\n".join(head)) + len(note) + len(entry) + sum(map(len, kept)) > limit:
            break
        kept.insert(0, entry)
    note = f"_{len(entries) - len(kept)} earlier chart(s) are not shown here: run chart.py list._\n\n"
    return ("\n".join(head) + note + "\n".join(kept)).rstrip() + "\n"


@dataclass
class ChartsView:  # pylint: disable=too-many-instance-attributes
    chat: Any
    scrub: Callable[[str], str]
    save: Callable[[], None]
    timezone: str = "UTC"
    on: bool = True
    _locks: dict[str, asyncio.Lock] = field(default_factory=dict)
    # Channels with a refresh already waiting: it will read everything new, so another is not needed.
    _waiting: set[str] = field(default_factory=set)
    # Refreshes under way, kept so they are not garbage collected mid-flight.
    tasks: set[asyncio.Task] = field(default_factory=set)
    _warned: bool = False
    _rename_warned: bool = False
    _pin_warned: bool = False

    def applies(self, conv: Conversation) -> bool:
        """Only an incident (or drill) in a channel of its own: never a hub thread or a question."""
        return self.on and bool(conv.incident) and bool(conv.channel) and conv.thread is None and not conv.archived

    def shows_timeline(self, conv: Conversation) -> bool:
        """Whether this conversation's canvas shows the timeline graphic (homelabia#483): not the fallback."""
        return self.applies(conv) and not conv.charts_fallback

    async def refresh(self, conv: Conversation) -> str | None:
        """Rewrite the view. Never raises: returns a problem for the gateway's status, or None.

        A burst of events costs at most two writes: the one running and one waiting, which reads the latest.
        """
        if not self.applies(conv) or conv.channel in self._waiting:
            return None
        self._waiting.add(conv.channel)
        lock = self._locks.setdefault(conv.channel, asyncio.Lock())
        async with lock:
            self._waiting.discard(conv.channel)
            try:
                await self._refresh(conv)
            except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
                log.warning("could not update the live charts view of %s", conv.incident, exc_info=True)
                return f"updating the live charts view failed: {type(exc).__name__}"
        return None

    async def _refresh(self, conv: Conversation) -> None:
        state = await asyncio.to_thread(harness.sre_common.read_incident_state, conv.incident)
        if state.get("auto"):
            # An unattended triage's record is private until it is promoted; promotion makes a new record.
            return
        found = await asyncio.to_thread(harness.chart_records.entries, conv.incident)
        # The canvas is made with the first thing it can show: the timeline graphic, or a chart (homelabia#483).
        held = list(conv.timeline_stale)
        drill = bool(state.get("drill"))
        args = (conv.incident, found, conv.image_links, self.timezone, self.scrub)
        if not conv.charts_fallback and (found or _linkable(conv.timeline_link)):
            text = render(*args, drill=drill, timeline=conv.timeline_link)
            if await self._canvas(conv, text, _title(conv.incident, drill)):
                await self._release(conv, held)
                return
        # No canvas shows the graphic now, so nothing need wait for one: the pinned message is its only place.
        await self._release(conv, held)
        if found:
            await self._message(conv, render(*args, drill=drill, limit=MESSAGE_LIMIT))

    async def _release(self, conv: Conversation, held: list[str]) -> None:
        """Delete the timeline files the canvas no longer shows: only those held before this write began."""
        if not held:
            return
        conv.timeline_stale = [file_id for file_id in conv.timeline_stale if file_id not in held]
        self.save()
        for file_id in held:
            gone = await asyncio.gather(self.chat.delete_file(file_id), return_exceptions=True)
            if isinstance(gone[0], Exception):
                log.info("could not delete an old timeline graphic file (%s)", type(gone[0]).__name__)

    async def _canvas(self, conv: Conversation, text: str, title: str) -> bool:
        """Write the canvas; False when the platform refuses it, and from then on this channel uses a message."""
        try:
            if conv.charts_canvas:
                try:
                    await self.chat.edit_canvas(conv.charts_canvas, text)
                    await self._name(conv, title)
                    return True
                except CanvasGone:
                    conv.charts_canvas = ""
                    self.save()
            conv.charts_canvas = await self.chat.create_channel_canvas(conv.channel, text, title)
            conv.charts_titled = True
            self.save()
            return True
        except CanvasRefused as exc:
            if not self._warned:
                self._warned = True
                log.warning("no canvas for the live charts view (%s); using a pinned message instead", exc)
            conv.charts_fallback = True
            self.save()
            return False

    async def _name(self, conv: Conversation, title: str) -> None:
        """Title a canvas made without one, once: a failure never stops the update and is not retried."""
        if conv.charts_titled:
            return
        renamed = await asyncio.gather(self.chat.rename_canvas(conv.charts_canvas, title), return_exceptions=True)
        if isinstance(renamed[0], Exception) and not self._rename_warned:
            self._rename_warned = True
            log.warning("could not title the live charts canvas (%s)", type(renamed[0]).__name__)
        conv.charts_titled = True
        self.save()

    async def _message(self, conv: Conversation, text: str) -> None:
        """The fallback: one pinned message, edited in place."""
        if conv.charts_ts:
            try:
                await self.chat.update_view(Posted(conv.channel, conv.charts_ts), text)
                return
            except Exception:
                # The message may be gone (deleted by a person): post a new one next time.
                conv.charts_ts = ""
                self.save()
                raise
        posted = await self.chat.post_view(Place(conv.channel), text)
        conv.charts_ts = posted.ts
        self.save()
        pinned = await asyncio.gather(self.chat.pin(posted), return_exceptions=True)
        if isinstance(pinned[0], Exception) and not self._pin_warned:
            # The message stays, unpinned: most likely no pins:write. Said once, not per update.
            self._pin_warned = True
            log.warning("could not pin the live charts view (%s)", type(pinned[0]).__name__)


def remember_link(conv: Conversation, digest: str, link: str | None) -> bool:
    """Keep where a posted image can be seen, for the view. Whether anything was kept."""
    if not link or not conv.incident:
        return False
    conv.image_links[digest] = link
    while len(conv.image_links) > MAX_LINKS:
        conv.image_links.pop(next(iter(conv.image_links)))
    return True


def for_gateway(chat: Any, scrub: Callable[[str], str], save: Callable[[], None], settings: Any) -> ChartsView:
    """The gateway's view, from its settings (timezone, charts)."""
    return ChartsView(chat=chat, scrub=scrub, save=save, timezone=settings.timezone, on=settings.charts)


class ChartsMixin:  # pylint: disable=too-few-public-methods
    """The gateway's side: start a refresh without holding up the agent's turn."""

    charts_view: ChartsView

    def _refresh_charts(self, session: Session) -> None:
        """Update the incident's live charts view in the background."""
        if not self.charts_view.applies(session.conv):
            return

        async def run() -> None:
            problem = await self.charts_view.refresh(session.conv)
            if problem:
                session.last_problem = problem

        task = asyncio.create_task(run())
        self.charts_view.tasks.add(task)
        task.add_done_callback(self.charts_view.tasks.discard)
