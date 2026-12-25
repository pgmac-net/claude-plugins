"""A conversation's incident: the record it opens, the channel it moves to, and the end of both."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Collection, MutableMapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

from sre_gateway import attachments, harness
from sre_gateway.carry_on import link_to, noted
from sre_gateway.chat import Incoming, NameTaken, Posted
from sre_gateway.naming import channel_name

if TYPE_CHECKING:
    from sre_gateway.agent import ToolOutput
    from sre_gateway.charts_view import ChartsView
    from sre_gateway.chat import ChatAdapter
    from sre_gateway.indicator import IndicatedChat
    from sre_gateway.security import PrivateRecords
    from sre_gateway.session import Session
    from sre_gateway.timeline_image import TimelineGraphic
    from sre_gateway.tracker import Tracker

log = logging.getLogger(__name__)


class Announce(Protocol):  # pylint: disable=too-few-public-methods
    """Says one line in the hub. A raw text must already be scrubbed and escaped."""

    def __call__(self, text: str, raw: bool = False) -> Awaitable[None]: ...


@dataclass(frozen=True)
class Incidents:  # pylint: disable=too-many-instance-attributes
    """Follows the agent's record calls, and keeps the conversation, its channel and the issue in step."""

    chat: ChatAdapter | IndicatedChat
    tracker: Tracker
    sessions: MutableMapping[str, Session]
    private_records: PrivateRecords
    timeline_graphic: TimelineGraphic
    charts_view: ChartsView
    # Who is invited to an incident's channel.
    responders: Collection[str]
    scrub: Callable[[str], str]
    save: Callable[[], None]
    announce: Announce

    async def on_output(self, session: Session, event: ToolOutput) -> None:
        call = session.calls.pop(event.tool_use_id, None)
        if call is None or call.name != "Bash" or event.is_error:
            return
        kind = harness.incident_call(command := str(call.input.get("command", "")))
        if kind in ("open", "attach", "promote"):
            state = harness.opened_incident(event.text)
            if state and not await self.private_records.refuses(session, state):
                before = session.conv.incident
                await self._opened(session, state)
                if kind == "promote" and before:
                    await self.announce(
                        f"Unattended triage {before} promoted to incident {state['id']}: {state.get('url')}"
                    )
        elif kind == "close" and session.conv.incident:
            self._end(session)
            await self.announce(f"{self._label(session)} {session.conv.incident} resolved: {session.conv.title}")
        elif kind == "dismiss" and session.conv.incident:
            self._end(session)
            await self.announce(f"Unattended triage {session.conv.incident} dismissed: not an incident.")
        if kind in ("open", "attach", "promote", "close") or harness.changes_timeline_graphic(command):
            self.timeline_graphic.redraw(session)
        if kind in ("open", "attach", "promote", "close") or harness.changes_charts_view(command):
            self.charts_view.update(session)

    async def _opened(self, session: Session, state: dict[str, Any]) -> None:
        conv = session.conv
        if conv.ended and state.get("status") != "resolved":
            # Working an open incident again: it takes alerts and is no longer reclaimable.
            conv.ended = False
            self.save()
        if conv.incident == state["id"]:
            return
        conv.incident, conv.title, conv.drill = state["id"], state.get("title", ""), bool(state.get("drill"))
        self.save()
        if conv.thread is None:
            # Already in a channel of its own: attaching to another incident changes only the record.
            await self.chat.post(session.place, f"This channel now follows {conv.incident}: {state.get('url')}")
            return
        channel = await self._create_channel(session, state)
        if channel is None:
            return
        hub_thread = session.place
        try:
            await self.chat.invite(channel, sorted(self.responders))
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("could not invite the responders")
            session.last_problem = "inviting the responders failed"
        conv.channel, conv.thread = channel, None
        del self.sessions[conv.key]
        conv.key = f"{channel}:None"
        self.sessions[conv.key] = session
        self.save()
        await self.chat.post(
            session.place,
            self.scrub(
                f"{self._label(session)} {conv.incident}: {conv.title}\nTracking issue: {state.get('url')}\n"
                "Messages from responders here reach the agent and are copied to the issue. "
                "Say `status` for the gateway's view."
            ),
        )
        link = self.chat.channel_link(channel)
        await self.chat.post(hub_thread, f"Continuing in {link}.", raw=True)
        # The title came from the agent: scrubbed and escaped before it sits beside the raw channel link.
        safe = [self.chat.escape(self.scrub(str(part))) for part in (conv.incident, conv.title, state.get("url"))]
        await self.announce(f"{self._label(session)} {safe[0]} opened: {safe[1]} · {safe[2]} · {link}", raw=True)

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

    async def mirror(
        self, session: Session, message: Incoming, name: str, reads: list[attachments.Read] | None = None
    ) -> None:
        """Copy a person's message to the tracking issue, so the issue stays the record.

        An attachment is described, never copied: a log can hold a secret the redaction misses, and the issue is
        not the place for it. The link leads to the original in chat (ADR 0023).
        """
        link = await link_to(self.chat, Posted(message.channel, message.ts))
        body = f"**{name}** (chat): {self.scrub(message.text.strip()) or ('(no text)' if reads else '')}"
        for line in attachments.metadata_lines(reads or []):
            body += f"\n\n{line}"
        if link:
            body += f"\n\n[message]({link})"
        with noted(log, session, "could not copy a message to the issue", "copying to the issue"):
            await self.private_records.tracker_for(session).comment(session.conv.incident or "", body)
            return
        await self.chat.post(session.place, "This message could not be copied to the tracking issue.")

    def _end(self, session: Session) -> None:
        """The incident is resolved or dismissed: it takes no more alerts and no triage slot."""
        session.conv.ended = True
        self.save()

    @staticmethod
    def _label(session: Session) -> str:
        return "Drill" if session.conv.drill else "Incident"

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
            self.save()
            await self.announce(f"{self._label(session)} {conv.incident} closed; its channel is archived.")
