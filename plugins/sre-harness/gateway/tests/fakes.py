"""In-memory stand-ins for a chat platform, an agent and the tracker."""

# The fakes keep the interfaces' signatures, whether or not they use every argument.
# pylint: disable=unused-argument

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from sre_gateway import harness
from sre_gateway.agent import AskPermission, Event, PermissionAnswer, TurnEnd
from sre_gateway.chat import (
    ApprovalView,
    CanvasGone,
    CanvasRefused,
    FileRef,
    FileUnavailable,
    ImageRefused,
    Menu,
    NameTaken,
    Place,
    Posted,
    SharedImage,
    ThreadGone,
    UploadRefused,
)
from sre_gateway.indicator import NAME

INDICATOR_PREFIX = f"{NAME} is "


@dataclass
class FakeChat:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    posts: list[tuple[Place, str]] = field(default_factory=list)
    approvals: list[tuple[Place, ApprovalView, Posted]] = field(default_factory=list)
    closed: dict[str, str] = field(default_factory=dict)
    told: list[tuple[str, str]] = field(default_factory=list)
    channels: list[str] = field(default_factory=list)
    invited: dict[str, list[str]] = field(default_factory=dict)
    archived: list[str] = field(default_factory=list)
    taken: set[str] = field(default_factory=set)
    fail_create: bool = False
    # Attachments: file id -> content, file id -> why it cannot be fetched, and the ids fetched.
    files: dict[str, bytes] = field(default_factory=dict)
    unavailable: dict[str, str] = field(default_factory=dict)
    downloads: list[str] = field(default_factory=list)
    handler: Any = None
    _ts: int = 0

    def _next(self) -> str:
        self._ts += 1
        return f"{self._ts}.000"

    async def start(self, handler: Any) -> None:  # pragma: no cover - not used by tests
        self.handler = handler

    async def stop(self) -> None:
        return None

    raw_posts: list[str] = field(default_factory=list)

    # The working indicator's lines, kept apart from posts so tests of what the gateway says are unchanged.
    lines: list[tuple[Place, str, str]] = field(default_factory=list)  # (place, ts, text) as posted
    edits: list[tuple[str, str]] = field(default_factory=list)  # (ts, text)
    deleted: list[str] = field(default_factory=list)
    typing: list[tuple[Place, bool]] = field(default_factory=list)
    # Everything posted, indicator lines and typing included, in order: (kind, text, place).
    timeline: list[tuple[str, str, Place]] = field(default_factory=list)
    fail_indicator: bool = False

    # For threads in a channel this made (a command thread), never in the hub.
    # Threads that take no more replies: their first messages' ts, or "*" for every one.
    gone_threads: set[str] = field(default_factory=set)
    # Awaited before each post in a thread, so a test can hold or fail it.
    in_thread: Any = None
    made: set[str] = field(default_factory=set)

    async def _reach(self, place: Place) -> None:
        if place.thread is None or place.channel not in self.made:
            return
        if self.in_thread is not None:
            await self.in_thread()
        if self.gone_threads & {"*", place.thread}:
            raise ThreadGone(place.thread)

    async def post(self, place: Place, text: str, raw: bool = False) -> Posted:
        await self._reach(place)
        posted = Posted(place.channel, self._next())
        if text.startswith(INDICATOR_PREFIX):
            if self.fail_indicator:
                raise RuntimeError("platform error")
            self.lines.append((place, posted.ts, text))
            self.timeline.append(("line", text, place))
            return posted
        self.posts.append((place, text))
        self.timeline.append(("post", text, place))
        if raw:
            self.raw_posts.append(text)
        return posted

    async def update(self, posted: Posted, text: str) -> None:
        if self.fail_indicator:
            raise RuntimeError("platform error")
        self.edits.append((posted.ts, text))

    async def delete(self, posted: Posted) -> None:
        if self.fail_indicator:
            raise RuntimeError("platform error")
        self.deleted.append(posted.ts)

    async def set_typing(self, place: Place, on: bool) -> None:
        if self.fail_indicator:
            raise RuntimeError("platform error")
        self.typing.append((place, on))
        self.timeline.append(("typing", "on" if on else "off", place))

    def live_lines(self) -> list[str]:
        """Indicator lines posted and not deleted."""
        return [ts for _place, ts, _text in self.lines if ts not in self.deleted]

    def escape(self, text: str) -> str:
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    async def permalink(self, posted: Posted) -> str | None:
        return f"https://chat.example.com/{posted.channel}/{posted.ts}"

    # Who each request mentioned, in the order of approvals.
    mentioned: list[tuple[str, ...]] = field(default_factory=list)
    # The requests' copies, which have no buttons, and every outcome shown: (message ts, outcome).
    copies: list[tuple[Place, ApprovalView, Posted]] = field(default_factory=list)
    outcomes: list[tuple[str, str]] = field(default_factory=list)
    # Who is in every channel; an exception is raised instead.
    member_ids: frozenset[str] | Exception = frozenset()
    member_reads: int = 0

    async def members(self, channel: str) -> frozenset[str]:
        self.member_reads += 1
        if isinstance(self.member_ids, Exception):
            raise self.member_ids
        return self.member_ids

    async def post_approval_copy(self, place: Place, view: ApprovalView, link: str | None) -> Posted:
        await self._reach(place)
        posted = Posted(place.channel, self._next())
        self.copies.append((place, view, posted))
        self.timeline.append(("copy", view.tool, place))
        return posted

    async def post_approval(self, place: Place, view: ApprovalView, mention: tuple[str, ...] = ()) -> Posted:
        posted = Posted(place.channel, self._next())
        self.approvals.append((place, view, posted))
        self.mentioned.append(mention)
        self.timeline.append(("approval", view.tool, place))
        return posted

    # Offers posted (homelabia#668): (place, menu, message); refuse_offer makes posting one fail.
    offers: list[tuple[Place, Menu, Posted]] = field(default_factory=list)
    refuse_offer: bool = False

    async def post_offer(self, place: Place, menu: Menu) -> Posted:
        if self.refuse_offer:
            raise RuntimeError("platform error")
        posted = Posted(place.channel, self._next())
        self.offers.append((place, menu, posted))
        self.timeline.append(("offer", menu.text, place))
        return posted

    async def close_approval(self, posted: Posted, view: ApprovalView, outcome: str) -> None:
        self.outcomes.append((posted.ts, outcome))
        if posted not in [copy for _place, _view, copy in self.copies]:
            self.closed[view.request_id] = outcome

    async def tell(self, place: Place, user: str, text: str) -> None:
        self.told.append((user, text))

    async def create_private_channel(self, name: str) -> str:
        if self.fail_create:
            raise RuntimeError("platform error")
        if name in self.taken:
            raise NameTaken(name)
        self.channels.append(name)
        channel = f"C{len(self.channels):08d}"
        self.made.add(channel)
        return channel

    async def invite(self, channel: str, users: list[str]) -> None:
        self.invited[channel] = list(users)

    async def archive(self, channel: str) -> None:
        self.archived.append(channel)

    async def user_name(self, user: str) -> str:
        return f"name-{user}"

    def channel_link(self, channel: str) -> str:
        return f"#{channel}"

    async def download(self, file: FileRef, max_bytes: int) -> bytes:
        self.downloads.append(file.id)
        if file.id in self.unavailable:
            raise FileUnavailable(self.unavailable[file.id])
        return self.files[file.id][: max_bytes + 1]

    # Images posted: (place, filename, title, bytes); refuse_upload makes the platform say no.
    uploads: list[tuple[Place, str, str, bytes]] = field(default_factory=list)
    refuse_upload: str | None = None

    async def upload(self, place: Place, data: bytes, filename: str, title: str) -> str | None:
        if self.refuse_upload:
            raise UploadRefused(self.refuse_upload)
        self.uploads.append((place, filename, title, data))
        self.timeline.append(("upload", title, place))
        return f"https://chat.example.com/files/{filename}"

    # The pinned timeline graphic: files uploaded unshared (id -> bytes), image messages (ts -> file id), pins,
    # deleted files; refuse_image makes image blocks refused, fail_pin makes pinning fail, lose_share hides the
    # message a shared upload made.
    images: dict[str, bytes] = field(default_factory=dict)
    image_posts: dict[str, str] = field(default_factory=dict)
    pins: list[str] = field(default_factory=list)
    deleted_files: list[str] = field(default_factory=list)
    refuse_image: bool = False
    fail_pin: bool = False
    lose_share: bool = False
    _file: int = 0

    def _file_id(self) -> str:
        self._file += 1
        return f"F{self._file}"

    async def upload_image(self, data: bytes, filename: str, title: str) -> str:
        if self.refuse_upload:
            raise UploadRefused(self.refuse_upload)
        file_id = self._file_id()
        self.images[file_id] = data
        return file_id

    async def image_link(self, file_id: str) -> str | None:
        return f"https://chat.example.com/files/{file_id}/image.png" if file_id in self.images else None

    async def post_image(self, place: Place, file_id: str, title: str) -> Posted:
        if self.refuse_image:
            raise ImageRefused("refused")
        posted = Posted(place.channel, self._next())
        self.image_posts[posted.ts] = file_id
        self.timeline.append(("image", title, place))
        return posted

    async def update_image(self, posted: Posted, file_id: str, title: str) -> None:
        if self.refuse_image:
            raise ImageRefused("refused")
        if posted.ts not in self.image_posts:
            raise RuntimeError("message_not_found")
        self.image_posts[posted.ts] = file_id

    async def share_image(self, place: Place, data: bytes, filename: str, title: str) -> SharedImage:
        file_id = self._file_id()
        self.images[file_id] = data
        posted = Posted(place.channel, self._next())
        self.image_posts[posted.ts] = file_id
        self.timeline.append(("image", title, place))
        return SharedImage(file_id, None if self.lose_share else posted)

    async def pin(self, posted: Posted) -> None:
        if self.fail_pin:
            raise RuntimeError("missing_scope")
        self.pins.append(posted.ts)

    async def delete_file(self, file_id: str) -> None:
        self.deleted_files.append(file_id)
        self.images.pop(file_id, None)

    # The live charts view (homelabia#477): canvas id -> its content, canvases made per channel, and the
    # fallback messages (ts -> content). refuse_canvas makes canvases refused with that reason.
    canvases: dict[str, str] = field(default_factory=dict)
    canvas_channels: dict[str, str] = field(default_factory=dict)
    canvas_edits: int = 0
    views: dict[str, str] = field(default_factory=dict)
    refuse_canvas: str = ""
    fail_view: bool = False
    canvas_titles: dict[str, str] = field(default_factory=dict)
    renames: int = 0
    refuse_rename: str = ""
    _canvas: int = 0

    async def create_channel_canvas(self, channel: str, markdown: str, title: str) -> str:
        if self.refuse_canvas:
            raise CanvasRefused(self.refuse_canvas)
        if channel in self.canvas_channels and self.canvas_channels[channel] in self.canvases:
            raise CanvasRefused("channel_canvas_already_exists")
        self._canvas += 1
        canvas_id = f"CV{self._canvas}"
        self.canvases[canvas_id] = markdown
        self.canvas_channels[channel] = canvas_id
        self.canvas_titles[canvas_id] = title
        return canvas_id

    async def edit_canvas(self, canvas_id: str, markdown: str) -> None:
        if self.refuse_canvas:
            raise CanvasRefused(self.refuse_canvas)
        if canvas_id not in self.canvases:
            raise CanvasGone(canvas_id)
        self.canvases[canvas_id] = markdown
        self.canvas_edits += 1

    async def rename_canvas(self, canvas_id: str, title: str) -> None:
        self.renames += 1
        if self.refuse_rename:
            raise CanvasRefused(self.refuse_rename)
        if canvas_id not in self.canvases:
            raise CanvasGone(canvas_id)
        self.canvas_titles[canvas_id] = title

    async def post_view(self, place: Place, markdown: str) -> Posted:
        posted = Posted(place.channel, self._next())
        self.views[posted.ts] = markdown
        return posted

    async def update_view(self, posted: Posted, markdown: str) -> None:
        if self.fail_view or posted.ts not in self.views:
            raise RuntimeError("message_not_found")
        self.views[posted.ts] = markdown

    def texts(self) -> list[str]:
        return [text for _place, text in self.posts]


@dataclass
class FakeTracker:
    comments: list[tuple[str, str]] = field(default_factory=list)
    closed: set[str] = field(default_factory=set)
    fail: bool = False

    async def comment(self, incident: str, body: str) -> None:
        if self.fail:
            raise RuntimeError("gh failed")
        self.comments.append((incident, body))

    # Typed timeline entries: (incident, type, text).
    entries: list[tuple[str, str, str]] = field(default_factory=list)

    async def entry(self, incident: str, entry_type: str, text: str, _timezone: str) -> None:
        if self.fail:
            raise RuntimeError("gh failed")
        self.entries.append((incident, entry_type, text))

    async def is_closed(self, incident: str) -> bool:
        return incident in self.closed

    # What a status reads: the incident records.
    records: Any = field(default_factory=harness.incident_summary.Summary)

    async def summary(self) -> Any:
        if self.fail:
            raise RuntimeError("gh failed")
        return self.records

    # Records in a repository the site does not list as private.
    public: set[str] = field(default_factory=set)

    def is_private(self, incident: str) -> bool:
        return incident not in self.public


class FakeDriver:
    """Plays a script: each turn yields the next list of events, or calls the permission callback."""

    def __init__(self, ask: AskPermission, script: list[list[Any]], log: dict[str, Any]):
        self.ask = ask
        self.script = script
        self.log = log
        self.session_id: str | None = None

    async def start(self, resume: str | None) -> None:
        self.log.setdefault("starts", []).append(resume)
        if self.log.get("fail_starts", 0) > 0:
            self.log["fail_starts"] -= 1
            raise RuntimeError("Control request timeout: initialize")
        self.session_id = resume or "session-1"

    async def turn(self, message: str):
        self.log.setdefault("messages", []).append(message)
        events = self.script.pop(0) if self.script else []
        for item in events:
            if isinstance(item, tuple) and item[0] == "ask":
                answer: PermissionAnswer = await self.ask(item[1], item[2], item[3])
                self.log.setdefault("answers", []).append(answer)
                continue
            if isinstance(item, tuple) and item[0] == "wait":
                await item[1].wait()
                continue
            yield item
            if isinstance(item, TurnEnd):  # a turn ends once, as the real driver's does
                return
        yield TurnEnd(self.session_id)

    async def interrupt(self) -> None:
        """Counted; does nothing unless the test gives an 'interrupt' to call."""
        self.log["interrupts"] = self.log.get("interrupts", 0) + 1
        if "interrupt" in self.log:
            self.log["interrupt"]()

    async def stop(self) -> None:
        self.log["stops"] = self.log.get("stops", 0) + 1


def driver_factory(script: list[list[Event | tuple]], log: dict[str, Any]):
    def make(  # noqa: PLR0913, PLR0917  # pylint: disable=too-many-arguments,too-many-positional-arguments
        ask: AskPermission,
        triage: bool = False,
        question: bool = False,
        security: str | None = None,
        private: bool = False,
        model: str | None = None,
    ) -> FakeDriver:
        log.setdefault("models", []).append(model)
        policy = (
            "question" if question else "triage-only" if triage else "quiet" if security and not private else "chat"
        )
        log.setdefault("policies", []).append(policy)
        log.setdefault("triage", []).append(triage)
        log.setdefault("security", []).append(security)
        log.setdefault("private", []).append(private)
        return FakeDriver(ask, script, log)

    return make


async def settle(times: int = 20) -> None:
    for _ in range(times):
        await asyncio.sleep(0)
