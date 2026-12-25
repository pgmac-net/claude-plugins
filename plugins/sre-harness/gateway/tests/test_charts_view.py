"""The live charts view (homelabia#477, ADR 0032): a channel canvas, or a pinned message when it is refused."""

from __future__ import annotations

import asyncio
import hashlib
import json

import pytest

from fakes import FakeChat, settle
from sre_gateway import charts_view, harness
from sre_gateway.agent import ToolCall, ToolOutput
from sre_gateway.chat import Incoming
from sre_gateway.session import Session
from sre_gateway.store import Conversation, Store
from test_gateway import OWNER, make, open_events, start_incident, write_incident  # pylint: disable=wrong-import-order
from test_timeline_image import Drawn, incident_file  # pylint: disable=wrong-import-order

INCIDENT = "incidents-7"
HELD = "TOKEN-" + "only-the-gateway-holds-this"
PROXY = "https://status.example.com"


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def png(salt: bytes) -> bytes:
    return b"\x89PNG\r\n\x1a\n" + b"\x00" * 16 + salt


def drawn(salt: bytes, title: str = "load", **extra) -> str:
    """A chart chart.py drew and kept for the incident; its sha256."""
    provenance = {
        "kind": "nagios",
        "title": title,
        "how": "chart.py nagios macro 'Load Average' --period day --at 2026-12-07T13:07:22Z",
        "source": f"nagiosgraph, through the status page's signed graph proxy ({PROXY})",
        "window": {"period": "day", "at": "2026-12-07T13:07:22Z"},
        "drawn_at": "2026-12-07T13:07:30Z",
        **extra,
    }
    return harness.chart_records.keep_drawn(INCIDENT, png(salt), provenance, {})


def posted(salt: bytes) -> str:
    """The gateway's copy of an image it posted for the incident."""
    data = png(salt)
    digest = hashlib.sha256(data).hexdigest()
    folder = harness.chart_records.image_files.incident_images_dir(INCIDENT)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{digest}.png").write_bytes(data)
    return digest


def view(chat: FakeChat, saves: list | None = None, **kw) -> charts_view.ChartsView:
    return charts_view.ChartsView(
        chat=chat,
        scrub=lambda text: text.replace(HELD, "[REDACTED]"),
        save=lambda: (saves if saves is not None else []).append(1),
        timezone="Australia/Brisbane",
        **kw,
    )


def conv(**extra) -> Conversation:
    return Conversation(key="C1:None", channel="C1", incident=INCIDENT, **extra)


@pytest.fixture
def incident(state):
    return write_incident(state)


# --- the canvas ---------------------------------------------------------------------------------


@pytest.mark.usefixtures("incident")
async def test_nothing_is_made_before_the_first_chart():
    chat, c = FakeChat(), conv()
    assert await view(chat).refresh(c) is None
    assert not chat.canvases and not chat.views and not c.charts_canvas


@pytest.mark.usefixtures("incident")
async def test_the_first_chart_makes_the_canvas_and_later_ones_edit_it():
    chat, c, saves = FakeChat(), conv(), []
    drawn(b"1")
    assert await view(chat, saves).refresh(c) is None
    assert c.charts_canvas == "CV1" and saves
    drawn(b"2", title="load week")
    assert await view(chat).refresh(c) is None
    assert list(chat.canvases) == ["CV1"] and chat.canvas_edits == 1
    assert "load week" in chat.canvases["CV1"] and not chat.views


@pytest.mark.usefixtures("incident")
async def test_each_chart_says_how_it_was_made_where_from_and_what_it_shows():
    one = drawn(b"1", title="load day", shows="load stays low", conclusion="not a load problem")
    two = posted(b"2")
    harness.chart_records.note(INCIDENT, two, {}, title="sar run queue", source="sar data of web01")
    c = conv(image_links={two: "https://example.slack.com/files/U1/F2/x.png"})
    chat = FakeChat()
    await view(chat).refresh(c)
    text = chat.canvases["CV1"]
    assert text.startswith("_Live:") and "# Charts" not in text, "the canvas title names it; no heading"
    assert f"## 1\\. load day · `{one[:8]}`" in text
    assert "`chart.py nagios macro 'Load Average' --period day --at 2026-12-07T13:07:22Z`" in text
    assert "**Source:** nagiosgraph" in text and "**Posted:** no" in text
    assert "**What it shows:** load stays low" in text and "**Conclusion:** not a load problem" in text
    assert "**Posted:** [yes, see the image](https://example.slack.com/files/U1/F2/x.png)" in text
    assert "**Source:** sar data of web01 (as the agent stated it)" in text
    assert "**How it was made:** not stated" in text
    assert "**What it shows:** _not described_" in text
    assert PROXY not in text
    assert "2 chart(s): 1 posted here, 1 not posted; 1 not described." in text


@pytest.mark.usefixtures("incident")
async def test_a_posted_image_without_a_known_link_says_posted():
    digest = posted(b"3")
    chat = FakeChat()
    await view(chat).refresh(conv())
    assert "**Posted:** yes" in chat.canvases["CV1"] and digest[:8] in chat.canvases["CV1"]


@pytest.mark.usefixtures("incident")
async def test_a_field_the_gateway_scrub_would_change_is_redacted_whole():
    drawn(b"1", title=f"load {HELD}", shows=f"see {HELD} here", conclusion="fine")
    chat = FakeChat()
    await view(chat).refresh(conv())
    text = chat.canvases["CV1"]
    assert HELD not in text and "only-the-gateway" not in text
    assert "## 1\\. \\[redacted\\]" in text and "**What it shows:** \\[redacted\\]" in text
    assert "**Conclusion:** fine" in text


@pytest.mark.usefixtures("incident")
async def test_agent_text_cannot_mention_link_or_format():
    drawn(b"1", title="<!channel> [x](https://evil.example)", shows="<@U1> **loud** # heading")
    chat = FakeChat(refuse_canvas="missing_scope")
    c = conv()
    await view(chat).refresh(c)
    text = chat.views[c.charts_ts]
    for live in ("<!channel>", "<@U1>", "[x](", "**loud**"):
        assert live not in text, live
    assert "<" not in text and ">" not in text
    assert "‹\\!channel›" in text and "‹@U1›" in text


@pytest.mark.usefixtures("incident")
async def test_no_control_sequence_survives_inside_a_url_or_the_redraw_command():
    drawn(
        b"1",
        title="https://x<!channel>",
        shows="https://x<https://e.example|l>",
        how="chart.py prom 'up < 1' --title '<!here>'",
    )
    chat = FakeChat(refuse_canvas="missing_scope")
    c = conv()
    await view(chat).refresh(c)
    text = chat.views[c.charts_ts]
    assert "<" not in text and ">" not in text
    assert "`chart.py prom 'up ‹ 1' --title '‹!here›'`" in text


@pytest.mark.usefixtures("incident")
async def test_a_bare_url_in_agent_text_is_shown_as_code_not_linked():
    drawn(b"1", title="see https://evil.example/x now", shows="www.evil.example/y and http://a.b", conclusion="ok")
    chat = FakeChat(refuse_canvas="missing_scope")
    c = conv()
    await view(chat).refresh(c)
    text = chat.views[c.charts_ts]
    assert "`https://evil.example/x`" in text and "`www.evil.example/y`" in text and "`http://a.b`" in text
    for bare in (" https://evil", " www.evil", " http://a"):
        assert bare not in text, bare


@pytest.mark.usefixtures("incident")
async def test_a_link_that_is_not_https_is_not_linked():
    digest = posted(b"4")
    chat = FakeChat()
    await view(chat).refresh(conv(image_links={digest: "javascript:alert(1)"}))
    assert "javascript" not in chat.canvases["CV1"] and "**Posted:** yes" in chat.canvases["CV1"]


async def test_a_drill_says_so(state):
    write_incident(state, drill=True)
    drawn(b"1")
    chat = FakeChat()
    await view(chat).refresh(conv())
    assert "DRILL" in chat.canvas_titles["CV1"]
    refused, c = FakeChat(refuse_canvas="missing_scope"), conv()
    await view(refused).refresh(c)
    assert "DRILL" in refused.views[c.charts_ts].splitlines()[0]


@pytest.mark.usefixtures("incident")
async def test_a_deleted_canvas_is_made_again():
    drawn(b"1")
    chat, c = FakeChat(), conv()
    await view(chat).refresh(c)
    del chat.canvases["CV1"]
    assert await view(chat).refresh(c) is None
    assert c.charts_canvas == "CV2" and not c.charts_fallback


# --- the title, and images chart.py did not draw (homelabia#482) -----------------------------------


@pytest.mark.parametrize(("drill", "title"), [(False, f"Charts: {INCIDENT}"), (True, f"Charts: {INCIDENT} (DRILL)")])
async def test_a_new_canvas_is_titled(state, drill, title):
    write_incident(state, drill=drill)
    drawn(b"1")
    chat, c = FakeChat(), conv()
    await view(chat).refresh(c)
    assert chat.canvas_titles == {"CV1": title} and c.charts_titled
    drawn(b"2", title="more")
    await view(chat).refresh(c)
    assert chat.renames == 0


@pytest.mark.usefixtures("incident")
async def test_a_canvas_made_before_titles_is_renamed_once():
    drawn(b"1")
    chat, c = FakeChat(), conv(charts_canvas="CV7")
    chat.canvases["CV7"] = "old"
    shown = view(chat)
    await shown.refresh(c)
    assert chat.canvas_titles == {"CV7": f"Charts: {INCIDENT}"} and c.charts_titled and chat.renames == 1
    chat.canvas_titles["CV7"] = "a person's name for it"
    drawn(b"2", title="more")
    await shown.refresh(c)
    assert chat.renames == 1 and chat.canvas_titles["CV7"] == "a person's name for it"


@pytest.mark.usefixtures("incident")
async def test_a_refused_rename_does_not_stop_the_update_and_is_not_retried():
    drawn(b"1")
    chat, c = FakeChat(refuse_rename="not_allowed"), conv(charts_canvas="CV7")
    chat.canvases["CV7"] = "old"
    assert await view(chat).refresh(c) is None
    assert chat.canvases["CV7"].startswith("_Live:") and c.charts_titled and not c.charts_fallback
    await view(chat).refresh(c)
    assert chat.renames == 1


@pytest.mark.usefixtures("incident")
async def test_an_image_made_another_way_shows_how_and_from_what():
    digest = posted(b"sar")
    harness.chart_records.note(
        INCIDENT, digest, {}, source="sar data of web01", how="sar -A -f sa08 > a.txt; sargraph graph a.txt -o x.png"
    )
    chat = FakeChat()
    await view(chat).refresh(conv())
    text = chat.canvases["CV1"]
    stated = "(as the agent stated it)"
    assert f"**How it was made:** `sar -A -f sa08 › a.txt; sargraph graph a.txt -o x.png` {stated}" in text
    assert f"**Source:** sar data of web01 {stated}" in text


@pytest.mark.usefixtures("incident")
async def test_stated_how_and_source_are_redacted_whole_and_made_inert():
    digest = posted(b"sar2")
    harness.chart_records.note(INCIDENT, digest, {}, source="<!channel> see https://e.example/x", how=f"curl {HELD}")
    chat = FakeChat()
    await view(chat).refresh(conv())
    text = chat.canvases["CV1"]
    assert HELD not in text and "**How it was made:** \\[redacted\\]" in text
    assert "<" not in text and "`https://e.example/x`" in text


@pytest.mark.parametrize(
    "given", ["see `https://x.example/y` now", "see https://x.example/y.", "(https://x.example/y), then"]
)
@pytest.mark.usefixtures("incident")
async def test_a_url_ends_before_a_backtick_or_punctuation(given):
    drawn(b"1", shows=given)
    chat = FakeChat()
    await view(chat).refresh(conv())
    text = chat.canvases["CV1"]
    assert "`https://x.example/y`" in text and "y'" not in text


# --- the timeline graphic on top (homelabia#483) ------------------------------------------------

TIMELINE = "https://chat.example.com/files/T1/timeline.png"


@pytest.mark.usefixtures("incident")
async def test_the_canvas_is_made_with_the_timeline_before_any_chart():
    chat, c = FakeChat(), conv(timeline_link=TIMELINE)
    assert await view(chat).refresh(c) is None
    text = chat.canvases[c.charts_canvas]
    assert f"![Timeline of {INCIDENT}]({TIMELINE})" in text and "No charts yet." in text


@pytest.mark.usefixtures("incident")
async def test_the_timeline_comes_before_the_charts_and_is_replaced_in_place():
    drawn(b"1", title="load day")
    chat, c = FakeChat(), conv(timeline_link=TIMELINE)
    shown = view(chat)
    await shown.refresh(c)
    text = chat.canvases[c.charts_canvas]
    assert text.index(TIMELINE) < text.index("load day") and "No charts yet." not in text
    c.timeline_link = "https://chat.example.com/files/T2/timeline.png"
    await shown.refresh(c)
    text = chat.canvases[c.charts_canvas]
    assert "T2/timeline.png" in text and TIMELINE not in text and text.count("![Timeline") == 1


@pytest.mark.usefixtures("incident")
async def test_a_timeline_link_that_is_not_https_is_left_out():
    drawn(b"1")
    chat, c = FakeChat(), conv(timeline_link="javascript:alert(1)")
    await view(chat).refresh(c)
    assert "javascript" not in chat.canvases[c.charts_canvas] and "![Timeline" not in chat.canvases[c.charts_canvas]


@pytest.mark.usefixtures("incident")
async def test_the_fallback_message_has_no_timeline_but_keeps_its_heading():
    drawn(b"1")
    chat, c = FakeChat(refuse_canvas="missing_scope"), conv(timeline_link=TIMELINE)
    await view(chat).refresh(c)
    assert chat.views[c.charts_ts].startswith(f"# Charts: {INCIDENT}") and TIMELINE not in chat.views[c.charts_ts]


@pytest.mark.usefixtures("incident")
async def test_old_timeline_files_go_only_after_the_canvas_shows_the_new_one(monkeypatch):
    chat, c = FakeChat(), conv(timeline_link=TIMELINE, timeline_stale=["F-old1", "F-old2"])
    shown = view(chat)
    real = chat.create_channel_canvas

    async def down(*_args):
        raise RuntimeError("ratelimited")

    monkeypatch.setattr(chat, "create_channel_canvas", down)
    assert await shown.refresh(c)
    assert chat.deleted_files == [] and c.timeline_stale == ["F-old1", "F-old2"] and not c.charts_fallback
    monkeypatch.setattr(chat, "create_channel_canvas", real)
    await shown.refresh(c)
    assert chat.deleted_files == ["F-old1", "F-old2"] and c.timeline_stale == []


@pytest.mark.usefixtures("incident")
async def test_a_file_held_during_a_write_waits_for_the_next_one(monkeypatch):
    chat, c = FakeChat(), conv(timeline_link=TIMELINE, timeline_stale=["F-old1"])
    shown = view(chat)
    real = chat.create_channel_canvas

    async def slow(channel, markdown, title):
        c.timeline_stale.append("F-during")  # a timeline redraw lands while the write is in flight
        return await real(channel, markdown, title)

    monkeypatch.setattr(chat, "create_channel_canvas", slow)
    await shown.refresh(c)
    assert chat.deleted_files == ["F-old1"] and c.timeline_stale == ["F-during"]


@pytest.mark.usefixtures("incident")
async def test_falling_back_releases_the_held_files():
    drawn(b"1")
    chat, c = FakeChat(refuse_canvas="missing_scope"), conv(timeline_link=TIMELINE, timeline_stale=["F-old"])
    await view(chat).refresh(c)
    assert c.charts_fallback and chat.deleted_files == ["F-old"] and c.timeline_stale == []


def test_whether_the_canvas_shows_the_timeline():
    shown = view(FakeChat())
    assert shown.shows_timeline(conv())
    assert not shown.shows_timeline(conv(charts_fallback=True))
    assert not view(FakeChat(), on=False).shows_timeline(conv())
    assert not shown.shows_timeline(Conversation(key="H:1", channel="H", thread="1.0", incident=INCIDENT))


# --- the fallback -------------------------------------------------------------------------------


@pytest.mark.usefixtures("incident")
async def test_a_refused_canvas_falls_back_to_one_pinned_message_for_good():
    drawn(b"1")
    chat, c = FakeChat(refuse_canvas="missing_scope"), conv()
    assert await view(chat).refresh(c) is None
    assert c.charts_fallback and c.charts_ts and chat.pins == [c.charts_ts]
    assert chat.views[c.charts_ts].startswith(f"# Charts: {INCIDENT}")
    chat.refuse_canvas = ""
    drawn(b"2", title="load week")
    await view(chat).refresh(c)
    assert not chat.canvases and list(chat.views) == [c.charts_ts] and "load week" in chat.views[c.charts_ts]


@pytest.mark.usefixtures("incident")
async def test_a_canvas_someone_else_made_falls_back():
    drawn(b"1")
    chat, c = FakeChat(), conv()
    chat.canvases["CV9"], chat.canvas_channels["C1"] = "theirs", "CV9"
    await view(chat).refresh(c)
    assert c.charts_fallback and chat.canvases["CV9"] == "theirs" and c.charts_ts


@pytest.mark.usefixtures("incident")
async def test_a_deleted_fallback_message_is_posted_again_next_time():
    drawn(b"1")
    chat, c = FakeChat(refuse_canvas="not_allowed"), conv()
    await view(chat).refresh(c)
    first = c.charts_ts
    del chat.views[first]
    assert await view(chat).refresh(c)
    assert c.charts_ts == ""
    assert await view(chat).refresh(c) is None and c.charts_ts and c.charts_ts != first


@pytest.mark.usefixtures("incident")
async def test_the_fallback_message_keeps_to_its_limit_newest_first_kept(monkeypatch):
    monkeypatch.setattr(charts_view, "MESSAGE_LIMIT", 900)
    for number in range(8):
        drawn(bytes([number]), title=f"chart number {number}", shows="x" * 60)
    chat, c = FakeChat(refuse_canvas="missing_scope"), conv()
    await view(chat).refresh(c)
    text = chat.views[c.charts_ts]
    assert len(text) <= 900 and "chart number 7" in text and "chart number 0" not in text
    assert "earlier chart(s) are not shown here" in text


@pytest.mark.usefixtures("incident")
async def test_pin_failure_leaves_the_message_unpinned():
    drawn(b"1")
    chat, c = FakeChat(refuse_canvas="missing_scope", fail_pin=True), conv()
    assert await view(chat).refresh(c) is None
    assert c.charts_ts and not chat.pins


# --- when it applies and when it runs ----------------------------------------------------------


@pytest.mark.usefixtures("incident")
async def test_skipped_where_it_does_not_apply():
    drawn(b"1")
    chat = FakeChat()
    for c in (
        Conversation(key="H:1", channel="H", thread="1.0", incident=INCIDENT),
        Conversation(key="C2:None", channel="C2"),
        conv(archived=True),
    ):
        assert await view(chat).refresh(c) is None
    assert await view(chat, on=False).refresh(conv()) is None
    assert not chat.canvases and not chat.views


async def test_an_unpromoted_triage_gets_no_view(state):
    incident = write_incident(state)
    incident["auto"] = True
    path = state / "xdg" / "sre-harness" / "incidents" / f"{INCIDENT}.json"
    path.write_text(json.dumps(incident), encoding="utf-8")
    drawn(b"1")
    chat = FakeChat()
    await view(chat).refresh(conv())
    assert not chat.canvases


@pytest.mark.usefixtures("incident")
async def test_a_burst_of_events_is_coalesced():
    drawn(b"1")
    chat, c = FakeChat(), conv()
    shown = view(chat)
    await asyncio.gather(*(shown.refresh(c) for _ in range(5)))
    assert list(chat.canvases) == ["CV1"] and chat.canvas_edits <= 1


@pytest.mark.usefixtures("incident")
async def test_a_failure_is_a_problem_not_an_exception(monkeypatch):
    drawn(b"1")

    def broken(_incident):
        raise OSError("disk")

    monkeypatch.setattr(harness.chart_records, "entries", broken)
    assert await view(FakeChat()).refresh(conv()) == "updating the live charts view failed: OSError"


@pytest.mark.usefixtures("incident")
async def test_an_update_runs_in_the_background_and_reports_its_problem(monkeypatch):
    drawn(b"1")
    chat, session = FakeChat(), Session(conv())
    shown = view(chat)
    shown.update(session)
    assert not chat.canvases, "the caller is not held up"
    await asyncio.gather(*list(shown.tasks))
    assert chat.canvases and session.last_problem is None
    monkeypatch.setattr(harness.chart_records, "entries", lambda _incident: 1 / 0)
    shown.update(session)
    await asyncio.gather(*list(shown.tasks))
    assert "ZeroDivisionError" in session.last_problem
    shown.update(Session(conv(archived=True)))
    assert not shown.tasks, "nothing is drawn where the view does not apply"


def test_switch():
    assert charts_view.enabled({})
    assert not charts_view.enabled({"SRE_GATEWAY_CHARTS": "off"})
    assert charts_view.enabled({"SRE_GATEWAY_CHARTS": "on"})


def test_a_restart_keeps_the_canvas_and_the_links(tmp_path):
    store = Store(tmp_path / "conversations.json")
    kept = conv(charts_canvas="CV1", charts_ts="1.0", charts_fallback=True, image_links={"a" * 64: "https://x"})
    kept.charts_titled = True
    store.save([kept])
    (loaded,) = store.load()
    assert (loaded.charts_canvas, loaded.charts_ts, loaded.charts_fallback) == ("CV1", "1.0", True)
    assert loaded.image_links == {"a" * 64: "https://x"} and loaded.charts_titled


def test_which_commands_refresh():
    refresh = harness.changes_charts_view
    assert refresh("uv run /p/scripts/chart.py nagios macro 'Load Average' -o /tmp/x.png --incident incidents-7")
    assert refresh("uv run /p/scripts/chart.py prom 'up' --since 1h -o x.png --incident=incidents-7")
    assert refresh("uv run /p/scripts/chart.py note abcdef12 --incident incidents-7 --shows x")
    assert refresh("uv run /p/scripts/chart.py --site /s note abcdef12 --clear conclusion")
    assert not refresh("uv run /p/scripts/chart.py prom 'up' --since 1h -o x.png")
    assert not refresh("uv run /p/scripts/chart.py list --incident incidents-7")
    assert not refresh("echo chart.py note")


# --- the gateway's triggers -------------------------------------------------------------------


async def drained(gateway) -> None:
    await settle()
    while gateway.charts_view.tasks or gateway.timeline_graphic.tasks:
        await asyncio.gather(*list(gateway.charts_view.tasks), *list(gateway.timeline_graphic.tasks))
        await settle()


async def test_a_note_refreshes_the_view_and_a_failed_call_does_not(state):
    incident = write_incident(state)
    note = "uv run /opt/plugin/scripts/chart.py note abcdef12 --incident incidents-7 --shows x"
    script = [
        open_events(incident),
        [ToolCall("t-n", "Bash", {"command": note}), ToolOutput("t-n", "{}", False)],
        [ToolCall("t-f", "Bash", {"command": note}), ToolOutput("t-f", "boom", True)],
    ]
    gateway, chat, _t, _r = make(state, script, {}, charts=True)
    await start_incident(gateway)
    await drained(gateway)
    assert not chat.canvases
    drawn(b"1")
    session = next(iter(gateway.sessions.values()))
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "note it", "50.0"))
    await drained(gateway)
    assert list(chat.canvases) == [session.conv.charts_canvas] and session.last_problem is None
    drawn(b"2", title="later")
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "again", "51.0"))
    await drained(gateway)
    assert "later" not in chat.canvases[session.conv.charts_canvas]
    await gateway.shutdown()


async def test_the_canvas_shows_the_timeline_from_open_and_swaps_it_on_a_phase_change(state, monkeypatch):
    monkeypatch.setattr(harness.timeline, "fetch", lambda _state, _responders=None: [])
    incident = incident_file(state)
    phase = "uv run /opt/plugin/scripts/incident.py set --phase Diagnosing --incident incidents-7"
    script = [open_events(incident), [ToolCall("t-p", "Bash", {"command": phase}), ToolOutput("t-p", "ok", False)]]
    gateway, chat, _t, _r = make(state, script, {}, charts=True, timeline=True, draw_timeline=Drawn())
    await start_incident(gateway)
    await drained(gateway)
    session = next(iter(gateway.sessions.values()))
    conv_ = session.conv
    first = conv_.timeline_file
    assert session.last_problem is None
    assert (
        f"/{first}/image.png" in chat.canvases[conv_.charts_canvas]
        and "No charts yet." in chat.canvases[conv_.charts_canvas]
    )
    await gateway.on_message(Incoming(conv_.channel, OWNER, "diagnose", "50.0"))
    await drained(gateway)
    text = chat.canvases[conv_.charts_canvas]
    assert conv_.timeline_file != first and f"/{conv_.timeline_file}/image.png" in text and f"/{first}/" not in text
    assert first in chat.deleted_files and conv_.timeline_stale == []
    await gateway.shutdown()


async def test_a_shared_image_is_linked_on_the_view(state, monkeypatch):
    incident = write_incident(state)
    digest = hashlib.sha256(png(b"shared")).hexdigest()
    (state / "spool.png").write_bytes(png(b"shared"))
    image = {"sha256": digest, "type": "png", "path": str(state / "spool.png"), "title": "load"}
    monkeypatch.setattr(harness, "shared_images", lambda _text: [image])
    share = ToolCall("t-s", "Bash", {"command": "uv run /opt/plugin/scripts/share.py /tmp/x.png --title 'load'"})
    script = [open_events(incident), [share, ToolOutput("t-s", json.dumps({"shared": digest}), False)]]
    gateway, chat, _t, _r = make(state, script, {}, charts=True)
    await start_incident(gateway)
    session = next(iter(gateway.sessions.values()))
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "share it", "50.0"))
    await drained(gateway)
    link = f"https://chat.example.com/files/{digest[:12]}.png"
    assert session.conv.image_links == {digest: link}
    assert f"[yes, see the image]({link})" in chat.canvases[session.conv.charts_canvas]
    await gateway.shutdown()
