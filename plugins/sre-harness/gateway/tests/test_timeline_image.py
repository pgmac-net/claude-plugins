"""The pinned timeline graphic (homelabia#450): when it is drawn, and how it is posted, pinned and updated."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from fakes import FakeChat, settle
from sre_gateway import harness, timeline_image
from sre_gateway.agent import ToolCall, ToolOutput
from sre_gateway.chat import Incoming
from sre_gateway.session import Session
from sre_gateway.store import Conversation
from test_gateway import OWNER, make, open_events, start_incident, write_incident  # pylint: disable=wrong-import-order

PNG = b"\x89PNG\r\n\x1a\nfake"
SECRET = "xoxb-" + "123456789012-abcdefghijkl"


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


@pytest.fixture
def entries(monkeypatch):
    """The incident's timeline as the tracker would give it; tests append to it."""
    found: list[dict] = []
    monkeypatch.setattr(harness.timeline, "fetch", lambda _state, _responders=None: list(found))
    return found


def incident_file(state: Path, **extra) -> dict:
    incident = write_incident(state)
    incident.update({"opened_at": "2026-12-07T02:00:00Z", "severity": "P2", **extra})
    path = state / "xdg" / "sre-harness" / "incidents" / f"{incident['id']}.json"
    path.write_text(json.dumps(incident), encoding="utf-8")
    return incident


class Drawn:
    """A drawer that records the models it was given."""

    def __init__(self):
        self.models: list[dict] = []

    async def __call__(self, model: dict) -> bytes:
        self.models.append(model)
        return PNG + str(len(self.models)).encode()


def graphic(chat: FakeChat, drawn: Drawn, saves: list | None = None, **kw) -> timeline_image.TimelineGraphic:
    return timeline_image.TimelineGraphic(
        chat=chat,
        scrub=lambda text: text.replace(SECRET, "[REDACTED]"),
        save=lambda: (saves if saves is not None else []).append(1),
        timezone="Australia/Brisbane",
        drawer=kw.pop("drawer", drawn),
        **kw,
    )


def conv(**extra) -> Conversation:
    return Conversation(key="C1:None", channel="C1", incident="incidents-7", **extra)


# --- the graphic on its own ------------------------------------------------------------------


@pytest.mark.usefixtures("entries")
async def test_first_draw_posts_pins_and_remembers(state):
    incident_file(state)
    chat, drawn, saves = FakeChat(), Drawn(), []
    c = conv()
    assert await graphic(chat, drawn, saves).refresh(c) is None
    assert c.timeline_ts and chat.pins == [c.timeline_ts]
    assert chat.image_posts[c.timeline_ts] == c.timeline_file
    assert saves and drawn.models[0]["incident"] == "incidents-7"


@pytest.mark.usefixtures("entries")
async def test_redraw_edits_the_same_message_and_deletes_the_old_file(state):
    incident_file(state)
    chat, drawn = FakeChat(), Drawn()
    g, c = graphic(chat, drawn), conv()
    await g.refresh(c)
    ts, first = c.timeline_ts, c.timeline_file
    await g.refresh(c)
    assert c.timeline_ts == ts and c.timeline_file != first
    assert chat.image_posts == {ts: c.timeline_file}
    assert chat.deleted_files == [first]
    assert chat.pins == [ts], "pinned once, not per update"


# --- on the live charts canvas (homelabia#483) ------------------------------------------------


@pytest.mark.usefixtures("entries")
async def test_the_current_files_link_is_kept(state):
    incident_file(state)
    chat, c = FakeChat(), conv()
    await graphic(chat, Drawn()).refresh(c)
    assert c.timeline_link == f"https://chat.example.com/files/{c.timeline_file}/image.png"


@pytest.mark.usefixtures("entries")
async def test_while_a_canvas_shows_it_the_old_file_is_held_not_deleted(state):
    incident_file(state)
    chat = FakeChat()
    g, c = graphic(chat, Drawn(), holds=lambda _conv: True), conv()
    await g.refresh(c)
    first = c.timeline_file
    await g.refresh(c)
    assert chat.deleted_files == [] and c.timeline_stale == [first] and first in chat.images
    assert c.timeline_link.endswith(f"/{c.timeline_file}/image.png")


@pytest.mark.usefixtures("entries")
async def test_reposting_holds_the_old_file_too(state):
    incident_file(state)
    chat = FakeChat()
    g, c = graphic(chat, Drawn(), holds=lambda _conv: True), conv(timeline_repost=True)
    await g.refresh(c)
    first = c.timeline_file
    await g.refresh(c)
    assert c.timeline_stale == [first] and first not in chat.deleted_files and c.timeline_link


@pytest.mark.usefixtures("entries")
async def test_refused_image_block_falls_back_to_repost(state):
    incident_file(state)
    chat, drawn = FakeChat(refuse_image=True), Drawn()
    g, c = graphic(chat, drawn), conv()
    await g.refresh(c)
    assert c.timeline_repost and c.timeline_ts and chat.pins == [c.timeline_ts]
    assert chat.deleted_files == ["F1"], "the unshared upload is not left behind"
    first_ts, first_file = c.timeline_ts, c.timeline_file
    await g.refresh(c)
    assert c.timeline_ts != first_ts and chat.pins[-1] == c.timeline_ts
    assert first_ts in chat.deleted and first_file in chat.deleted_files


@pytest.mark.usefixtures("entries")
async def test_pin_failure_degrades_to_an_unpinned_message(state):
    incident_file(state)
    chat = FakeChat(fail_pin=True)
    c = conv()
    assert await graphic(chat, Drawn()).refresh(c) is None
    assert c.timeline_ts in chat.image_posts and not chat.pins


@pytest.mark.usefixtures("entries")
async def test_deleted_message_is_posted_again_next_time(state):
    incident_file(state)
    chat, g, c = FakeChat(), graphic(FakeChat(), Drawn()), conv()
    g.chat = chat
    await g.refresh(c)
    chat.image_posts.clear()  # a person deleted it
    assert "failed" in (await g.refresh(c) or "")
    assert c.timeline_ts == ""
    await g.refresh(c)
    assert c.timeline_ts in chat.image_posts


async def test_draw_failure_is_a_problem_not_an_exception(state, entries):
    incident_file(state)
    del entries

    async def broken(_model):
        raise timeline_image.DrawFailed("drawing exited 2")

    problem = await graphic(FakeChat(), Drawn(), drawer=broken).refresh(conv())
    assert problem == "updating the timeline graphic failed: DrawFailed"


async def test_labels_go_through_the_gateway_scrub(state, entries):
    incident_file(state)
    entries.append({"type": "milestone", "at": "2026-12-07T02:10:00Z", "text": f"Token {SECRET} rotated"})
    drawn = Drawn()
    await graphic(FakeChat(), drawn).refresh(conv())
    model = json.dumps(drawn.models[0])
    assert SECRET not in model and "[redacted]" in model


@pytest.mark.usefixtures("entries")
async def test_skipped_where_it_does_not_apply(state):
    incident_file(state)
    chat, drawn = FakeChat(), Drawn()
    await graphic(chat, drawn).refresh(conv(thread="1.0"))  # still in a hub thread
    await graphic(chat, drawn, on=False).refresh(conv())  # turned off
    await graphic(chat, drawn).refresh(Conversation(key="C1:None", channel="C1"))  # no incident
    assert not drawn.models and not chat.image_posts


@pytest.mark.usefixtures("entries")
async def test_unpromoted_triage_gets_no_graphic(state):
    incident_file(state, auto=True)
    drawn = Drawn()
    assert await graphic(FakeChat(), drawn).refresh(conv()) is None
    assert not drawn.models


def test_switch():
    assert timeline_image.enabled({})
    assert timeline_image.enabled({timeline_image.ENV: "on"})
    assert not timeline_image.enabled({timeline_image.ENV: " OFF "})


def test_which_commands_redraw():
    redraw = harness.changes_timeline_graphic
    assert redraw("uv run /p/scripts/incident.py set --phase Diagnosing --incident incidents-7")
    assert redraw("uv run /p/scripts/incident.py --incident incidents-7 set --severity P1 --phase=Mitigating")
    assert redraw("uv run /p/scripts/timeline.py add --type milestone --text 'Cause found'")
    assert redraw("uv run /p/scripts/timeline.py add --text x --type=milestone")
    assert not redraw("uv run /p/scripts/incident.py set --severity P1")
    assert not redraw("uv run /p/scripts/timeline.py add --type update --text 'milestone soon'")
    assert not redraw("echo incident.py set --phase Diagnosing")


async def test_a_redraw_reports_its_problem_and_always_hands_on_to_the_canvas(state, entries):
    del entries
    incident_file(state)

    async def broken(_model):
        raise timeline_image.DrawFailed("drawing exited 2")

    handed_on = []
    view = graphic(FakeChat(), Drawn(), redrawn=handed_on.append)
    session = Session(conv())
    view.redraw(session)
    await asyncio.gather(*list(view.tasks))
    assert session.last_problem is None and handed_on == [session]
    view.drawer = broken
    view.redraw(session)
    await asyncio.gather(*list(view.tasks))
    assert "DrawFailed" in session.last_problem and handed_on == [session, session]
    view.redraw(Session(conv(archived=True)))
    assert not view.tasks and len(handed_on) == 2, "nothing is drawn where the graphic does not apply"


# --- the gateway's triggers ------------------------------------------------------------------------


async def drained(gateway) -> None:
    """Wait for the background redraws: they read state in a thread, which settle() alone does not wait for."""
    await settle()
    while gateway.timeline_graphic.tasks:
        await asyncio.gather(*list(gateway.timeline_graphic.tasks))
        await settle()


async def test_opening_the_incident_draws_and_a_phase_change_redraws(state, entries):
    del entries
    incident = incident_file(state)
    phase = "uv run /opt/plugin/scripts/incident.py set --phase Diagnosing --incident incidents-7"
    script = [open_events(incident), [ToolCall("t-p", "Bash", {"command": phase}), ToolOutput("t-p", "ok", False)]]
    drawn = Drawn()
    gateway, chat, _t, _r = make(state, script, {}, timeline=True, draw_timeline=drawn)
    await start_incident(gateway)
    await drained(gateway)
    session = next(iter(gateway.sessions.values()))
    assert session.last_problem is None
    assert len(drawn.models) == 1 and chat.pins == [session.conv.timeline_ts]
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "diagnose", "50.0"))
    await drained(gateway)
    assert len(drawn.models) == 2 and len(chat.image_posts) == 1
    await gateway.shutdown()


async def test_failed_tool_call_does_not_redraw(state, entries):
    del entries
    incident = incident_file(state)
    phase = "uv run /opt/plugin/scripts/incident.py set --phase Diagnosing"
    script = [open_events(incident), [ToolCall("t-p", "Bash", {"command": phase}), ToolOutput("t-p", "boom", True)]]
    drawn = Drawn()
    gateway, _chat, _t, _r = make(state, script, {}, timeline=True, draw_timeline=drawn)
    await start_incident(gateway)
    await drained(gateway)
    session = next(iter(gateway.sessions.values()))
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "diagnose", "50.0"))
    await drained(gateway)
    assert len(drawn.models) == 1
    await gateway.shutdown()
