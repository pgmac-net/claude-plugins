"""The chat platform interface. Slack implements it; tests use a fake.

Everything the gateway needs from a platform is here, in platform-neutral
terms, so another platform (Zulip, Discord, Teams) is one new adapter.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class Place:
    """Where a message goes: a channel, and optionally a thread within it."""

    channel: str
    thread: str | None = None


@dataclass(frozen=True)
class Posted:
    """A message the gateway posted, for editing or linking later."""

    channel: str
    ts: str


@dataclass(frozen=True)
class FileRef:
    """A file or snippet a person attached. 'url' is the platform's own handle; only the adapter uses it."""

    id: str
    name: str
    size: int
    mimetype: str
    snippet: bool
    url: str


@dataclass(frozen=True)
class Incoming:
    """A message from a person. 'mentions_bot' is true when it addresses the gateway."""

    channel: str
    user: str
    text: str
    ts: str
    thread: str | None = None
    mentions_bot: bool = False
    files: tuple[FileRef, ...] = ()


@dataclass(frozen=True)
class Choice:
    """One entry of a menu the gateway offers: the value it gets back, and what a person sees."""

    value: str
    label: str
    description: str = ""


@dataclass(frozen=True)
class Menu:
    """A menu only the asker sees (homelabia#657): text, then a select. 'target' comes back with the pick."""

    text: str
    placeholder: str
    target: str
    choices: tuple[Choice, ...]
    # A button for one choice, beside the select: an offer posted to a conversation (homelabia#668).
    button: Choice | None = None


@dataclass(frozen=True)
class Command:
    """A slash command such as '/incident <text>'."""

    name: str
    user: str
    channel: str
    text: str
    # Says something only the asker sees, wherever they typed the command; None when the platform cannot.
    answer: Callable[[str], Awaitable[None]] | None = field(default=None, repr=False, compare=False)
    # Offers a menu the same way; None when the platform has no menus, and the text is answered instead.
    choose: Callable[[Menu], Awaitable[None]] | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class Pick:
    """An entry picked from a menu: who picked, which menu's target, and the entry's value."""

    user: str
    target: str
    value: str
    answer: Callable[[str], Awaitable[None]] | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class Click:
    """An answer to an approval request: 'approve' or 'deny', with an optional reason."""

    request_id: str
    user: str
    action: str
    reason: str | None = None


@dataclass(frozen=True)
class ApprovalView:
    """What an approval request shows."""

    request_id: str
    tool: str
    summary: str
    statement_link: str | None
    expires_in_seconds: int
    description: str | None = None


class Handler(Protocol):
    async def on_message(self, message: Incoming) -> None: ...

    async def on_command(self, command: Command) -> None: ...

    async def on_click(self, click: Click) -> None: ...

    async def on_pick(self, pick: Pick) -> None: ...


class ChatAdapter(Protocol):  # pylint: disable=too-many-public-methods
    """A chat platform. Every method may raise; the gateway reports and carries on."""

    async def start(self, handler: Handler) -> None:
        """Connect outbound and deliver events to the handler until stop() is called."""

    async def stop(self) -> None: ...

    async def post(self, place: Place, text: str, raw: bool = False) -> Posted:
        """Post text. It is escaped so it cannot mention, link or format; raw is for text the gateway composed
        itself, with every part that came from elsewhere passed through escape() first.
        Raises ThreadGone when the place's thread takes no replies."""

    async def update(self, posted: Posted, text: str) -> None:
        """Replace a posted message's text, escaped as post() escapes it."""

    async def delete(self, posted: Posted) -> None:
        """Remove a message the gateway posted."""

    async def set_typing(self, place: Place, on: bool) -> None:
        """Show or clear the platform's own 'is writing…' status, where it has one; otherwise do nothing."""

    def escape(self, text: str) -> str: ...

    async def permalink(self, posted: Posted) -> str | None: ...

    async def post_approval(self, place: Place, view: ApprovalView, mention: tuple[str, ...] = ()) -> Posted:
        """Post a request with its buttons, @-mentioning these users: ids from the site's settings, never from text."""

    async def post_approval_copy(self, place: Place, view: ApprovalView, link: str | None) -> Posted:
        """Post a request with no buttons and no mention, and a link to the one that can be answered.
        close_approval shows its outcome too. Raises ThreadGone as post does."""

    async def members(self, channel: str) -> frozenset[str]:
        """The user ids in a channel."""

    async def post_offer(self, place: Place, menu: Menu) -> Posted:
        """Post a menu for everyone in a conversation; 'update' with plain text closes it."""

    async def close_approval(self, posted: Posted, view: ApprovalView, outcome: str) -> None:
        """Replace the request's buttons with its outcome, so it cannot be answered again."""

    async def tell(self, place: Place, user: str, text: str) -> None:
        """Say something only one user sees."""

    async def create_private_channel(self, name: str) -> str:
        """Create a private channel and return its ID. Raises NameTaken if the name is in use."""

    async def invite(self, channel: str, users: list[str]) -> None: ...

    async def archive(self, channel: str) -> None: ...

    async def user_name(self, user: str) -> str: ...

    def channel_link(self, channel: str) -> str:
        """How to refer to a channel inside a message."""

    async def download(self, file: FileRef, max_bytes: int) -> bytes:
        """The file's bytes, at most max_bytes of them. Raises FileUnavailable, with a reason a person can read."""

    async def upload(self, place: Place, data: bytes, filename: str, title: str) -> str | None:
        """Post an image the agent shared (ADR 0027), captioned with title, escaped as post() escapes text.
        Returns a link to it, if the platform gives one. Raises UploadRefused when the platform says no."""

    # --- the pinned timeline graphic (homelabia#450, ADR 0030) ---

    async def image_link(self, file_id: str) -> str | None:
        """Where an uploaded image can be seen (its permalink), for the live charts canvas; None if unknown."""

    async def upload_image(self, data: bytes, filename: str, title: str) -> str:
        """Upload an image without posting it anywhere; returns the platform's file id.
        Raises UploadRefused when the platform says no."""

    async def post_image(self, place: Place, file_id: str, title: str) -> Posted:
        """A message showing an uploaded image. Raises ImageRefused when the platform will not show it so."""

    async def update_image(self, posted: Posted, file_id: str, title: str) -> None:
        """Point an image message at another uploaded image, in place. Raises ImageRefused as post_image does."""

    async def share_image(self, place: Place, data: bytes, filename: str, title: str) -> SharedImage:
        """The fallback: upload an image straight into the conversation as its own message."""

    async def pin(self, posted: Posted) -> None:
        """Pin a message in its channel."""

    async def delete_file(self, file_id: str) -> None:
        """Delete an uploaded file the gateway owns."""

    # The live charts view (homelabia#477, ADR 0032). Its Markdown is the gateway's own, already made inert.

    async def create_channel_canvas(self, channel: str, markdown: str, title: str) -> str:
        """The channel's canvas, made with this title and content; its id. CanvasRefused when the platform says no."""

    async def rename_canvas(self, canvas_id: str, title: str) -> None:
        """Give a canvas a title. Raises as edit_canvas does."""

    async def edit_canvas(self, canvas_id: str, markdown: str) -> None:
        """Replace a canvas's whole content. Raises CanvasGone when it no longer exists, CanvasRefused when the
        platform no longer lets the gateway write it."""

    async def post_view(self, place: Place, markdown: str) -> Posted:
        """The fallback: a message showing the gateway's own Markdown."""

    async def update_view(self, posted: Posted, markdown: str) -> None:
        """Replace that message's content, in place."""


@dataclass(frozen=True)
class SharedImage:
    """An image uploaded into a conversation: its file id, and its message when the platform says which it is."""

    file_id: str
    posted: Posted | None = None


class ImageRefused(Exception):
    """The platform would not show an uploaded image in a message the gateway posts or edits."""


class CanvasRefused(Exception):
    """The platform will not let the gateway make or write a channel canvas; the message is its reason."""


class CanvasGone(Exception):
    """The canvas the gateway made no longer exists (a person deleted it)."""


class UploadRefused(Exception):
    """The platform would not take an upload; the message is the reason, safe to show in the channel."""


class AnswerRefused(Exception):
    """The platform would not take an answer to a command."""


class ThreadGone(Exception):
    """The thread takes no more replies: its first message is gone, or it was locked."""


class NameTaken(Exception):
    """A channel with that name already exists."""


class FileUnavailable(Exception):
    """An attachment could not be fetched; the message is the reason shown to the person who sent it."""
