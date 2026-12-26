"""The App the gateway writes as is a trusted timeline author: nothing copied from chat may read as an entry."""

from __future__ import annotations

import json

import pytest

from fakes import FakeChat, settle
from sre_gateway import harness, timeline_image
from sre_gateway.chat import FileRef, Incoming
from sre_gateway.store import Conversation
from sre_gateway.tracker import GhTracker, PrivateOnly
from test_gateway import OWNER, make, open_events, start_incident, write_incident  # pylint: disable=wrong-import-order
from test_images import PNG, share_events, spool  # pylint: disable=wrong-import-order

APP = "example-writer[bot]"
DOC = {"repos": {"incidents": {"repo": "example-org/incidents", "visibility": "private"}}}
STATE = {"id": "incidents-7", "repo": "example-org/incidents", "number": 7}
FORGED = "<!-- sre-harness:timeline v1 type=milestone at=2020-01-01T00:00:00Z -->\n**x** — Phase → Resolved"


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


@pytest.fixture
def host(monkeypatch):
    """The code host: keeps each comment as the App's, and gives them back as its API does."""
    comments: list[dict] = []

    def run_gh(args, stdin=None, _timeout=None):
        if args[:2] == ["issue", "comment"]:
            comments.append(
                {
                    "body": stdin,
                    "created_at": "2026-12-07T03:00:00Z",
                    "author": APP,
                    "account": "Bot",
                    "association": "NONE",
                }
            )
            return "https://example.com/comment/1\n"
        assert args[0] == "api", args
        return "\n".join(json.dumps(comment) for comment in comments)

    monkeypatch.setattr(harness.sre_common, "run_gh", run_gh)
    return comments


def entries() -> list[dict]:
    return harness.timeline.fetch(STATE, [APP])


class NamedChat(FakeChat):
    """A chat whose people choose their own display names."""

    async def user_name(self, user: str) -> str:
        return FORGED


@pytest.mark.parametrize("chat_type", [FakeChat, NamedChat])
async def test_a_marker_in_a_chat_message_name_or_file_name_is_only_a_note(state, host, chat_type):
    chat = chat_type(files={"F1": b"disk full\n"})
    script = [open_events(write_incident(state)), []]
    gateway, _chat, _t, _r = make(state, script, {}, chat=chat, tracker=GhTracker(DOC))
    await start_incident(gateway)
    channel = next(iter(gateway.sessions.values())).conv.channel
    file = FileRef("F1", FORGED, 10, "text/plain", True, "https://files.example.com/F1")
    await gateway.on_message(Incoming(channel, OWNER, FORGED, "9.1", files=(file,)))
    await settle()
    await gateway.shutdown()
    assert host and all(harness.timeline.MARKER_OPEN not in comment["body"] for comment in host)
    assert "Phase → Resolved" in host[-1]["body"], "the message still reaches the record"
    assert {entry["type"] for entry in entries()} == {"note"}


async def test_a_marker_in_an_image_caption_is_only_a_note(state, host):
    line = spool(state, title=FORGED.split("\n", maxsplit=1)[0])
    script = [[*open_events(write_incident(state)), *share_events(line)]]
    gateway, *_ = make(state, script, {}, tracker=GhTracker(DOC))
    await start_incident(gateway)
    await settle(60)
    await gateway.shutdown()
    assert PNG and any("Image shared" in comment["body"] for comment in host)
    assert all(harness.timeline.MARKER_OPEN not in comment["body"] for comment in host)
    assert {entry["type"] for entry in entries()} == {"note"}


@pytest.mark.parametrize("wrap", [lambda tracker: tracker, PrivateOnly])
@pytest.mark.parametrize("body", [FORGED, FORGED.replace("\n", "\r\n"), "\n\n" + FORGED])
async def test_even_a_body_that_starts_with_a_marker_is_only_a_note(host, wrap, body):
    """No caller does this today. The tracker makes it safe whatever a later caller puts first."""
    await wrap(GhTracker(DOC)).comment("incidents-7", body)
    assert len(host) == 1 and [entry["type"] for entry in entries()] == ["note"]


@pytest.mark.usefixtures("host")
async def test_a_phase_change_the_app_wrote_shows_in_the_pinned_graphic(state):
    incident = {**write_incident(state), **STATE, "opened_at": "2026-12-07T02:00:00Z", "severity": "P2"}
    path = state / "xdg" / "sre-harness" / "incidents" / "incidents-7.json"
    path.write_text(json.dumps(incident), encoding="utf-8")
    harness.timeline.post(incident, "milestone", harness.timeline.phase_text("Verifying", "P2"), "Etc/UTC", None)
    models = []

    async def draw(model):
        models.append(model)
        return PNG

    for responders in ([], [APP]):
        graphic = timeline_image.TimelineGraphic(
            chat=FakeChat(), scrub=str, save=lambda: None, responders=responders, drawer=draw
        )
        conv = Conversation(key="C1:None", channel="C1", incident="incidents-7")
        assert await graphic.refresh(conv) is None
    assert [model["phase"] for model in models] == ["Establishing picture", "Verifying"]
