"""Tests for chart records and the charts page of an incident (homelabia#451, ADR 0031)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import struct
import subprocess  # noqa: S404 - git init in a temp directory
import tempfile
from pathlib import Path
from typing import Any

import audit
import audit_hook
import chart
import chart_records
import chat_policy
import image_files
import pytest
import sre_common
import state_gc
from sre_common import SiteError

INCIDENT = "incidents-7"
OTHER = "incidents-8"
TOKEN = "ghp_" + "a" * 36
PROXY = {"url": "https://status.example.com", "key_file": "nagiosgraph-key"}


def png(width: int = 600, height: int = 225, salt: bytes = b"") -> bytes:
    header = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", width, height)
    return header + b"\x00" * 16 + salt


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A home, configuration and state of the test's own, with the graph signing key in place."""
    home = tmp_path / "home"
    places = {"HOME": home, "XDG_CONFIG_HOME": home / ".config", "XDG_STATE_HOME": tmp_path / "state"}
    for name, path in places.items():
        monkeypatch.setenv(name, str(path))
    (home / ".config" / "sre-harness").mkdir(parents=True)
    for name in (sre_common.NO_CURRENT_ENV, sre_common.READONLY_ENV, sre_common.TRIAGE_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
    (tmp_path / "tmp").mkdir()
    key = home / ".config" / "sre-harness" / "nagiosgraph-key"
    key.write_text("s3cret-signing-key\n")
    key.chmod(0o600)
    return home


def open_incident(incident_id: str = INCIDENT, current: bool = True, **extra: Any) -> None:
    sre_common.write_incident_state({"id": incident_id, "status": "open", **extra}, make_current=current)


def doc_with(tmp_path: Path) -> dict[str, Any]:
    return {
        "incident": {"evidence_dir": str(tmp_path / "evidence"), "timezone": "Etc/UTC"},
        "monitoring": [{"name": "alerts", "type": "nagios", "graph_proxy": PROXY}],
    }


def nagios(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, incident: str | None, data: bytes | None = None, **overrides: Any
) -> dict:
    monkeypatch.setattr(chart, "fetch_graph", lambda url: data or png())
    values = {"host": "web01", "service": "Load Average", "period": "day", "at": "now", "title": None, **overrides}
    args = argparse.Namespace(incident=incident, output=str(tmp_path / "tmp" / "g.png"), **values)
    return chart.cmd_nagios(args, doc_with(tmp_path))


def posted(incident_id: str, data: bytes) -> str:
    """An image the gateway posted for the incident, as images.py keeps it."""
    digest = hashlib.sha256(data).hexdigest()
    path = image_files.incident_images_dir(incident_id) / f"{digest}.png"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return digest


# --- keeping a drawn chart -------------------------------------------------------------------


def test_a_chart_drawn_for_an_incident_is_kept_with_how_it_was_drawn(tmp_path, monkeypatch):
    open_incident()
    result = nagios(tmp_path, monkeypatch, INCIDENT)
    assert result["kept_for"] == INCIDENT
    digest = result["sha256"]
    kept = chart_records.charts_dir(INCIDENT) / f"{digest}.png"
    assert kept.read_bytes() == png()
    assert kept.stat().st_mode & 0o077 == 0
    record = chart_records.load_records(INCIDENT)[digest]
    assert record["kind"] == "nagios"
    assert record["how"].startswith("chart.py nagios web01 'Load Average' --period day --at ")
    assert "graph proxy (https://status.example.com)" in record["source"]
    assert record["window"]["period"] == "day" and record["drawn_at"]


def test_every_provenance_string_is_redacted_before_it_is_kept(monkeypatch):
    open_incident()
    monkeypatch.setenv("METRICS_TOKEN", "metrics-secret-value-123")
    doc = {"slo": {"token_env": "METRICS_TOKEN"}}
    provenance = {
        "kind": "prom",
        "title": f"load {TOKEN}",
        "query": 'up{job="metrics-secret-value-123"}',
        "how": f"chart.py prom 'up' --title {TOKEN}",
        "window": {"start": "2026-12-07T00:00:00Z", "step": 60, "note": TOKEN},
    }
    digest = chart_records.keep_drawn(INCIDENT, png(), provenance, doc)
    stored = (chart_records.charts_dir(INCIDENT) / f"{digest}.json").read_text(encoding="utf-8")
    assert TOKEN not in stored and "metrics-secret-value-123" not in stored
    assert json.loads(stored)["window"]["step"] == 60


@pytest.mark.parametrize(
    ("url", "recorded"),
    [
        ("https://" + ":".join(("user", "pass")) + "@prom.example.com:9090/api", "https://prom.example.com:9090/api"),
        ("https://token@prom.example.com/", "https://prom.example.com/"),
        ("https://prom.example.com/prometheus", "https://prom.example.com/prometheus"),
    ],
)
def test_a_url_is_recorded_without_its_userinfo(url, recorded):
    assert chart.without_userinfo(url) == recorded


def test_outside_chat_a_chart_is_kept_for_the_current_incident(tmp_path, monkeypatch):
    open_incident()
    assert nagios(tmp_path, monkeypatch, None)["kept_for"] == INCIDENT


def test_with_no_incident_nothing_is_kept(tmp_path, monkeypatch):
    result = nagios(tmp_path, monkeypatch, None)
    assert result["kept_for"] is None and "note" not in result
    assert not (tmp_path / "state" / "sre-harness" / "charts").exists()


def test_under_the_gateway_the_current_incident_is_never_assumed(tmp_path, monkeypatch):
    open_incident()
    monkeypatch.setenv(sre_common.NO_CURRENT_ENV, "1")
    result = nagios(tmp_path, monkeypatch, None)
    assert result["kept_for"] is None and "--incident" in result["note"]


def test_a_read_only_session_keeps_nothing_for_an_incident(tmp_path, monkeypatch):
    open_incident()
    monkeypatch.setenv(sre_common.NO_CURRENT_ENV, "1")
    monkeypatch.setenv(sre_common.READONLY_ENV, "1")
    with pytest.raises(SiteError, match="read-only"):
        nagios(tmp_path, monkeypatch, INCIDENT)
    result = nagios(tmp_path, monkeypatch, None)
    assert result["kept_for"] is None and "note" not in result
    with pytest.raises(SiteError, match="read-only"):
        chart_records.incident_for_writing(INCIDENT)


def test_a_triage_keeps_charts_only_for_the_record_it_opened(tmp_path, monkeypatch):
    open_incident(triage_token="b" * 32)
    open_incident(OTHER, current=False)
    monkeypatch.setenv(sre_common.TRIAGE_ENV, "b" * 32)
    assert nagios(tmp_path, monkeypatch, INCIDENT)["kept_for"] == INCIDENT
    with pytest.raises(SiteError, match="unattended triage"):
        nagios(tmp_path, monkeypatch, OTHER)


def test_an_incident_id_that_is_not_one_is_refused_before_it_names_a_path():
    with pytest.raises(SiteError, match="not an incident id"):
        chart_records.incident_for_writing("../../etc")


def test_once_the_log_is_committed_nothing_more_is_kept(tmp_path, monkeypatch):
    open_incident()
    (tmp_path / "state" / "sre-harness" / "audit").mkdir(parents=True)
    audit.release_capture(INCIDENT)
    with pytest.raises(SiteError, match="committed"):
        nagios(tmp_path, monkeypatch, INCIDENT)
    assert nagios(tmp_path, monkeypatch, None)["kept_for"] is None
    assert audit_hook.is_closed(INCIDENT)


def test_drawing_the_same_chart_again_keeps_the_notes(tmp_path, monkeypatch):
    open_incident()
    digest = nagios(tmp_path, monkeypatch, INCIDENT)["sha256"]
    chart_records.note(INCIDENT, digest[:8], {}, shows="load climbs at 02:00")
    nagios(tmp_path, monkeypatch, INCIDENT)
    assert chart_records.load_records(INCIDENT)[digest]["shows"] == "load climbs at 02:00"


# --- notes ---------------------------------------------------------------------------------------


def test_a_note_is_redacted_flattened_and_capped(tmp_path, monkeypatch):
    open_incident()
    digest = nagios(tmp_path, monkeypatch, INCIDENT)["sha256"]
    record = chart_records.note(INCIDENT, digest[:10], {}, shows=f"load\n\nspike {TOKEN}", conclusion="x" * 5000)
    assert TOKEN not in record["shows"] and "\n" not in record["shows"]
    assert len(record["conclusion"]) == chart_records.MAX_TEXT


def test_a_drawn_charts_source_cannot_be_restated(tmp_path, monkeypatch):
    open_incident()
    digest = nagios(tmp_path, monkeypatch, INCIDENT)["sha256"]
    with pytest.raises(SiteError, match="recorded its source"):
        chart_records.note(INCIDENT, digest, {}, source="made up")


def test_a_shared_image_gets_its_source_from_the_agent():
    open_incident()
    digest = posted(INCIDENT, png(salt=b"sar"))
    record = chart_records.note(INCIDENT, digest[:8], {}, source="sargraph of sar -q on web01", title="run queue")
    assert (record["kind"], record["source"], record["title"]) == ("other", "sargraph of sar -q on web01", "run queue")


def test_a_full_digest_is_taken_before_the_gateway_has_posted_it():
    open_incident()
    digest = hashlib.sha256(b"in flight").hexdigest()
    assert chart_records.note(INCIDENT, digest, {}, shows="queue")["sha256"] == digest


@pytest.mark.parametrize(
    ("given", "message"), [("abc", "first 8 hex"), ("zzzzzzzz", "first 8 hex"), ("12345678", "no chart")]
)
def test_a_prefix_must_name_one_known_image(given, message):
    open_incident()
    with pytest.raises(SiteError, match=message):
        chart_records.note(INCIDENT, given, {}, shows="x")


def test_an_ambiguous_prefix_is_refused(monkeypatch):
    open_incident()
    monkeypatch.setattr(chart_records, "posted_images", lambda _id: {"ab" * 32: Path("a"), "ab" * 31 + "cd": Path("b")})
    with pytest.raises(SiteError, match="matches 2"):
        chart_records.resolve_digest(INCIDENT, "abababab")


def test_a_note_says_something():
    open_incident()
    with pytest.raises(SiteError, match="--shows"):
        chart_records.note(INCIDENT, "a" * 64, {})
    with pytest.raises(SiteError, match="empty"):
        chart_records.note(INCIDENT, "a" * 64, {}, shows="   ")


# --- how an image chart.py did not draw was made (homelabia#482) ------------------------------------

COMMANDS = "sar -A -f /var/log/sysstat/sa08 > sa08.txt; sargraph graph sa08.txt -o sar.png"


def test_a_shared_image_says_how_it_was_made():
    open_incident()
    digest = posted(INCIDENT, png(salt=b"how"))
    record = chart_records.note(INCIDENT, digest, {}, how=COMMANDS)
    assert (record["kind"], record["how"]) == ("other", COMMANDS)
    assert chart_records.listing(INCIDENT)[0]["how_known"] is True
    page = chart_records.render_page(INCIDENT)
    assert f"**How it was made:** `{COMMANDS}` (as the agent stated it)" in page


def test_a_shared_image_without_how_says_not_stated():
    open_incident()
    digest = posted(INCIDENT, png(salt=b"nohow"))
    chart_records.note(INCIDENT, digest, {}, shows="s")
    assert chart_records.listing(INCIDENT)[0]["how_known"] is False
    assert "**How it was made:** not drawn by chart.py; not stated" in chart_records.render_page(INCIDENT)


def test_a_drawn_charts_how_cannot_be_restated_or_cleared(tmp_path, monkeypatch):
    open_incident()
    digest = nagios(tmp_path, monkeypatch, INCIDENT)["sha256"]
    before = chart_records.load_records(INCIDENT)[digest]["how"]
    for given in ({"how": "made up"}, {"clear": ("how",)}):
        with pytest.raises(SiteError, match="recorded its source"):
            chart_records.note(INCIDENT, digest, {}, **given)
    assert chart_records.load_records(INCIDENT)[digest]["how"] == before
    assert chart_records.listing(INCIDENT)[0]["how_known"] is True


def test_how_is_redacted_like_the_other_fields_and_can_be_cleared():
    open_incident()
    digest = posted(INCIDENT, png(salt=b"howclear"))
    record = chart_records.note(INCIDENT, digest, {}, how=f"curl -H {TOKEN}\n  | sargraph")
    assert TOKEN not in record["how"] and "\n" not in record["how"]
    assert "how" not in chart_records.note(INCIDENT, digest, {}, clear=("how",))


def test_the_command_takes_how(site, capsys, monkeypatch):
    monkeypatch.setenv("SRE_HARNESS_SITE", str(site))
    open_incident()
    digest = posted(INCIDENT, png(salt=b"howcli"))
    assert chart.main(["note", digest, "--incident", INCIDENT, "--how", COMMANDS]) == 0
    capsys.readouterr()
    assert chart_records.load_records(INCIDENT)[digest]["how"] == COMMANDS


# --- clearing (homelabia#478) --------------------------------------------------------------------


@pytest.mark.parametrize("field", ["shows", "conclusion", "source", "title"])
def test_a_field_of_a_shared_image_can_be_cleared(field):
    open_incident()
    digest = posted(INCIDENT, png(salt=b"clear"))
    chart_records.note(INCIDENT, digest, {}, shows="s", conclusion="c", source="src", title="t")
    record = chart_records.note(INCIDENT, digest, {}, clear=(field,))
    assert field not in record
    assert field not in chart_records.load_records(INCIDENT)[digest]
    assert {"shows", "conclusion", "source", "title"} - {field} <= set(record)


def test_one_field_can_be_cleared_while_another_is_set(tmp_path, monkeypatch):
    open_incident()
    digest = nagios(tmp_path, monkeypatch, INCIDENT)["sha256"]
    chart_records.note(INCIDENT, digest, {}, shows="old", conclusion="stale")
    record = chart_records.note(INCIDENT, digest, {}, shows="new", clear=("conclusion",))
    assert record["shows"] == "new" and "conclusion" not in record


def test_clearing_and_setting_the_same_field_is_refused():
    open_incident()
    digest = posted(INCIDENT, png(salt=b"same"))
    chart_records.note(INCIDENT, digest, {}, conclusion="c")
    with pytest.raises(SiteError, match="both set and cleared"):
        chart_records.note(INCIDENT, digest, {}, conclusion="x", clear=("conclusion",))
    assert chart_records.load_records(INCIDENT)[digest]["conclusion"] == "c"


@pytest.mark.parametrize("field", ["source", "title"])
def test_a_drawn_charts_provenance_cannot_be_cleared(tmp_path, monkeypatch, field):
    open_incident()
    digest = nagios(tmp_path, monkeypatch, INCIDENT)["sha256"]
    before = chart_records.load_records(INCIDENT)[digest][field]
    with pytest.raises(SiteError, match="recorded its source"):
        chart_records.note(INCIDENT, digest, {}, clear=(field,))
    assert chart_records.load_records(INCIDENT)[digest][field] == before


def test_clearing_an_image_with_no_record_is_refused_and_makes_none():
    open_incident()
    digest = posted(INCIDENT, png(salt=b"norecord"))
    for given in (digest, "f" * 64):
        with pytest.raises(SiteError, match="nothing to clear"):
            chart_records.note(INCIDENT, given, {}, clear=("conclusion",))
    assert chart_records.load_records(INCIDENT) == {}


def test_an_unknown_field_cannot_be_cleared():
    open_incident()
    digest = posted(INCIDENT, png(salt=b"unknown"))
    chart_records.note(INCIDENT, digest, {}, shows="s")
    with pytest.raises(SiteError, match="cannot clear"):
        chart_records.note(INCIDENT, digest, {}, clear=("sha256",))


def test_clearing_what_is_already_empty_changes_nothing_else():
    open_incident()
    digest = posted(INCIDENT, png(salt=b"twice"))
    chart_records.note(INCIDENT, digest, {}, shows="s", conclusion="c")
    first = chart_records.note(INCIDENT, digest, {}, clear=("conclusion",))
    second = chart_records.note(INCIDENT, digest, {}, clear=("conclusion",))
    assert {k: v for k, v in second.items() if k != "noted_at"} == {k: v for k, v in first.items() if k != "noted_at"}


def test_the_list_and_page_show_a_cleared_field_as_never_written():
    open_incident()
    digest = posted(INCIDENT, png(salt=b"page"))
    chart_records.note(INCIDENT, digest, {}, shows="queue grows", conclusion="disk")
    chart_records.note(INCIDENT, digest, {}, clear=("shows", "conclusion"))
    (item,) = chart_records.listing(INCIDENT)
    assert (item["described"], item["concluded"]) == (False, False)
    page = chart_records.render_page(INCIDENT)
    assert "queue grows" not in page and "disk" not in page
    assert "**What it shows:** _not described_" in page and "**Conclusion:** _none recorded_" in page


def test_the_command_clears_and_reports_it(site, capsys, monkeypatch):
    monkeypatch.setenv("SRE_HARNESS_SITE", str(site))
    open_incident()
    digest = posted(INCIDENT, png(salt=b"cli"))
    chart_records.note(INCIDENT, digest, {}, shows="s", conclusion="c")
    args = ["note", digest, "--incident", INCIDENT, "--clear", "conclusion", "--clear", "shows"]
    assert chart.main(args) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["cleared"] == ["conclusion", "shows"]
    assert (out["described"], out["concluded"]) == (False, False)
    with pytest.raises(SystemExit):
        chart.main(["note", digest, "--incident", INCIDENT, "--clear", "everything"])


# --- titles (homelabia#479) --------------------------------------------------------------------

AT = "2026-12-01T10:49:30Z"


def stored(digest: str) -> str:
    return chart_records.load_records(INCIDENT)[digest]["title"]


def test_a_nagios_title_carries_the_window_end_in_the_site_time_zone(tmp_path, monkeypatch):
    open_incident()
    result = nagios(tmp_path, monkeypatch, INCIDENT, at=AT)
    assert result["title"] == "web01 Load Average (day to 01 Dec 10:49)"
    assert stored(result["sha256"]) == result["title"]
    doc = doc_with(tmp_path)
    doc["incident"]["timezone"] = "Australia/Brisbane"
    monkeypatch.setattr(chart, "fetch_graph", lambda url: png(salt=b"tz"))
    args = argparse.Namespace(
        host="web01", service="Load Average", period="day", at=AT, title=None, incident=INCIDENT,
        output=str(tmp_path / "tmp" / "g.png"),
    )  # fmt: skip
    assert chart.cmd_nagios(args, doc)["title"] == "web01 Load Average (day to 01 Dec 20:49)"


def test_a_long_service_name_keeps_the_window_end(tmp_path, monkeypatch):
    result = nagios(tmp_path, monkeypatch, None, service="s" * 128, host="h" * 100, at=AT)
    assert len(result["title"]) <= 200 and result["title"].endswith("(day to 01 Dec 10:49)")


def test_a_nagios_title_can_be_given(tmp_path, monkeypatch):
    open_incident()
    result = nagios(tmp_path, monkeypatch, INCIDENT, title="load before the fix")
    assert result["title"] == "load before the fix" == stored(result["sha256"])
    monkeypatch.setenv(sre_common.NO_CURRENT_ENV, "1")
    assert nagios(tmp_path, monkeypatch, None, title="not kept")["title"] == "not kept"
    args = chart.build_parser().parse_args(["nagios", "h", "s", "--title", "t", "-o", "x.png"])
    assert args.title == "t"


def test_a_repeated_title_is_numbered(tmp_path, monkeypatch):
    open_incident()
    titles = [
        nagios(tmp_path, monkeypatch, INCIDENT, data=png(salt=salt), title="load")["title"]
        for salt in (b"1", b"2", b"3")
    ]
    assert titles == ["load", "load (2)", "load (3)"]


def test_a_numbered_title_stays_within_the_limit(tmp_path, monkeypatch):
    open_incident()
    nagios(tmp_path, monkeypatch, INCIDENT, data=png(salt=b"a"), title="x" * 200)
    second = nagios(tmp_path, monkeypatch, INCIDENT, data=png(salt=b"b"), title="x" * 200)["title"]
    assert len(second) == 200 and second.endswith(" (2)")


def test_redrawing_the_same_image_keeps_its_title(tmp_path, monkeypatch):
    open_incident()
    first = nagios(tmp_path, monkeypatch, INCIDENT, title="load")
    again = nagios(tmp_path, monkeypatch, INCIDENT, title="load")
    assert (first["sha256"], again["title"]) == (again["sha256"], "load")
    assert nagios(tmp_path, monkeypatch, INCIDENT, title="renamed")["title"] == "load"


def test_a_shared_images_title_is_numbered_too(tmp_path, monkeypatch):
    open_incident()
    nagios(tmp_path, monkeypatch, INCIDENT, title="load")
    digest = posted(INCIDENT, png(salt=b"shared"))
    assert chart_records.note(INCIDENT, digest, {}, title="load")["title"] == "load (2)"
    assert chart_records.note(INCIDENT, digest, {}, title="load")["title"] == "load (2)"


def test_the_list_and_page_name_each_chart_distinctly(tmp_path, monkeypatch):
    open_incident()
    one = nagios(tmp_path, monkeypatch, INCIDENT, data=png(salt=b"p1"), title="load")["sha256"]
    two = nagios(tmp_path, monkeypatch, INCIDENT, data=png(salt=b"p2"), title="load")["sha256"]
    assert sorted(item["title"] for item in chart_records.listing(INCIDENT)) == ["load", "load (2)"]
    headings = [line for line in chart_records.render_page(INCIDENT).splitlines() if line.startswith("## ")]
    assert sorted(line.split(". ", 1)[1] for line in headings) == sorted(
        [f"load · `{one[:8]}`", f"load \\(2\\) · `{two[:8]}`"]
    )


# --- the redraw command carries the title (homelabia#480) --------------------------------------


def prom(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, title: str | None) -> dict:
    series = [{"metric": {}, "values": [[1, "1"], [2, "1"]]}]
    monkeypatch.setattr(chart, "range_query", lambda *args: series)
    monkeypatch.setattr(chart.slo, "read_token", lambda settings: "t")
    doc = {**doc_with(tmp_path), "slo": {"url": "https://prom.example.com"}}
    args = argparse.Namespace(
        query="up", since="1h", until="now", step=None, title=title, incident=INCIDENT,
        output=str(tmp_path / "tmp" / "p.png"),
    )  # fmt: skip
    return chart.cmd_prom(args, doc)


def kept(digest: str) -> dict[str, Any]:
    return chart_records.load_records(INCIDENT)[digest]


@pytest.mark.parametrize("draw", [prom, lambda t, m, title: nagios(t, m, INCIDENT, title=title)])
def test_the_command_that_redraws_a_chart_carries_the_title_given(tmp_path, monkeypatch, draw):
    open_incident()
    record = kept(draw(tmp_path, monkeypatch, 'load "before" the fix')["sha256"])
    assert shlex.split(record["how"])[-2:] == ["--title", 'load "before" the fix']
    assert "given_title" not in record


@pytest.mark.parametrize("draw", [prom, lambda t, m, title: nagios(t, m, INCIDENT, title=title)])
def test_a_default_title_is_not_in_the_command(tmp_path, monkeypatch, draw):
    open_incident()
    assert "--title" not in kept(draw(tmp_path, monkeypatch, None)["sha256"])["how"]


def test_a_numbered_title_keeps_what_was_given_and_the_page_says_so(tmp_path, monkeypatch):
    open_incident()
    first = nagios(tmp_path, monkeypatch, INCIDENT, data=png(salt=b"g1"), title="load")["sha256"]
    second = nagios(tmp_path, monkeypatch, INCIDENT, data=png(salt=b"g2"), title="load")["sha256"]
    assert "given_title" not in kept(first)
    assert (kept(second)["title"], kept(second)["given_title"]) == ("load (2)", "load")
    assert kept(second)["how"].endswith("--title load")
    page = chart_records.render_page(INCIDENT)
    line = '- **Numbered on this page:** the title "load" was already used.'
    assert page.count("Numbered on this page") == 1 and line in page
    nagios(tmp_path, monkeypatch, INCIDENT, data=png(salt=b"g2"), title="load")
    assert kept(second)["given_title"] == "load"


def test_redrawing_the_same_image_keeps_the_command_that_matches_its_title(tmp_path, monkeypatch):
    open_incident()
    digest = nagios(tmp_path, monkeypatch, INCIDENT, title="load", at="2026-12-01T10:00:00Z")["sha256"]
    before = kept(digest)
    nagios(tmp_path, monkeypatch, INCIDENT, title="renamed", at="2026-12-01T11:00:00Z")
    after = kept(digest)
    assert (after["title"], after["how"], after["window"]) == (before["title"], before["how"], before["window"])


def test_a_shared_images_numbered_title_is_explained_and_cleared_with_it(tmp_path, monkeypatch):
    open_incident()
    nagios(tmp_path, monkeypatch, INCIDENT, title="load")
    digest = posted(INCIDENT, png(salt=b"g3"))
    assert chart_records.note(INCIDENT, digest, {}, title="load")["given_title"] == "load"
    assert "given_title" not in chart_records.note(INCIDENT, digest, {}, title="other")
    chart_records.note(INCIDENT, digest, {}, title="load")
    assert "given_title" not in chart_records.note(INCIDENT, digest, {}, clear=("title",))


def test_a_secret_in_a_title_is_in_neither_the_command_nor_the_given_title(tmp_path, monkeypatch):
    open_incident()
    nagios(tmp_path, monkeypatch, INCIDENT, data=png(salt=b"s1"), title=f"x {TOKEN}")
    digest = nagios(tmp_path, monkeypatch, INCIDENT, data=png(salt=b"s2"), title=f"x {TOKEN}")["sha256"]
    record = kept(digest)
    assert record["given_title"] and TOKEN not in json.dumps(record)


def test_the_note_command_needs_an_incident_under_the_gateway(site, capsys, monkeypatch):
    monkeypatch.setenv("SRE_HARNESS_SITE", str(site))
    monkeypatch.setenv(sre_common.NO_CURRENT_ENV, "1")
    open_incident()
    assert chart.main(["note", "a" * 64, "--shows", "x"]) == 2
    assert "--incident" in capsys.readouterr().err
    assert chart.main(["note", "a" * 64, "--shows", "x", "--incident", INCIDENT]) == 0
    assert json.loads(capsys.readouterr().out)["described"] is True


# --- listing and the page ------------------------------------------------------------------------


def test_list_shows_what_is_not_described(tmp_path, monkeypatch, site, capsys):
    monkeypatch.setenv("SRE_HARNESS_SITE", str(site))
    open_incident()
    drawn = nagios(tmp_path, monkeypatch, INCIDENT)["sha256"]
    shared = posted(INCIDENT, png(salt=b"other"))
    chart_records.note(INCIDENT, drawn, {}, shows="load")
    assert chart.main(["list", "--incident", INCIDENT]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["not_described"] == [shared[:12]]
    assert {(item["sha256"], item["shown"]) for item in out["images"]} == {(drawn[:12], False), (shared[:12], True)}


def test_no_charts_means_no_page():
    assert chart_records.render_page(INCIDENT) is None


def test_the_page_can_be_read_before_the_commit(tmp_path, monkeypatch, site, capsys):
    monkeypatch.setenv("SRE_HARNESS_SITE", str(site))
    open_incident()
    assert chart.main(["page", "--incident", INCIDENT]) == 0
    assert capsys.readouterr().out == f"No charts or shared images for {INCIDENT}.\n"
    result = nagios(tmp_path, monkeypatch, INCIDENT)
    assert chart.main(["page", "--incident", INCIDENT]) == 0
    assert capsys.readouterr().out.startswith(f"# Charts: {INCIDENT}\n")
    assert chart.main(["list", "--incident", INCIDENT]) == 0
    assert json.loads(capsys.readouterr().out)["images"][0]["file"] == result["file"]


def test_the_page_tells_each_images_story(tmp_path, monkeypatch):
    open_incident()
    drawn = nagios(tmp_path, monkeypatch, INCIDENT, at=AT)["sha256"]
    chart_records.note(INCIDENT, drawn, {}, shows="load climbs", conclusion="the backup caused it")
    shared = posted(INCIDENT, png(salt=b"sar"))
    page = chart_records.render_page(INCIDENT, "Etc/UTC")
    assert page.startswith(f"# Charts: {INCIDENT}\n")
    assert "2 image(s): 1 shown in chat, 1 not shown; 1 not described." in page
    assert f"![web01 Load Average \\(day to 01 Dec 10:49\\)](./{INCIDENT}.images/{drawn}.png)" in page
    assert "**What it shows:** load climbs" in page and "**Conclusion:** the backup caused it" in page
    assert "`chart.py nagios web01 'Load Average' --period day --at " in page
    assert f". image {shared[:12]}\n" in page
    assert "**Where it came from:** _not stated_" in page and "not drawn by chart.py" in page
    assert "**What it shows:** _not described_" in page


def test_agent_text_cannot_link_embed_or_inject_html():
    open_incident()
    digest = posted(INCIDENT, png(salt=b"x"))
    chart_records.note(INCIDENT, digest, {}, title="# [click](https://evil.example)", shows="<img src=x> ![a](b)")
    page = chart_records.render_page(INCIDENT)
    for live in (r"(?<!\\)\[click", r"(?<!\\)<img", r"(?<!\\)!\[a"):
        assert not re.search(live, page), live
    assert "## 1. \\# \\[click\\]\\(https://evil.example\\)" in page
    assert "**What it shows:** \\<img src=x\\> \\!\\[a\\]\\(b\\)" in page


def test_a_record_file_that_is_not_its_own_is_ignored():
    open_incident()
    directory = chart_records.charts_dir(INCIDENT)
    directory.mkdir(parents=True)
    (directory / f"{'a' * 64}.json").write_text(json.dumps({"sha256": "b" * 64, "shows": "forged"}))
    (directory / "notes.json").write_text("{}")
    assert chart_records.load_records(INCIDENT) == {}


# --- the commit, gc and the policy ---------------------------------------------------------------


def test_audit_commit_writes_the_page_and_the_charts_never_shown(tmp_path, monkeypatch):
    open_incident()
    drawn = nagios(tmp_path, monkeypatch, INCIDENT)["sha256"]
    shared = posted(INCIDENT, png(salt=b"posted"))
    tree = tmp_path / "tree"
    tree.mkdir()
    subprocess.run(["git", "init", "-q", str(tree)], check=True)  # noqa: S607
    target = Path("audit") / f"{INCIDENT}.jsonl"
    assert audit._add_images(tree, target, INCIDENT) == 1  # pylint: disable=protected-access
    assert audit._add_charts(tree, target, INCIDENT, "Etc/UTC") == 2  # pylint: disable=protected-access
    folder = tree / "audit" / f"{INCIDENT}.images"
    assert sorted(path.name for path in folder.iterdir()) == sorted([f"{drawn}.png", f"{shared}.png"])
    page = (tree / "audit" / f"{INCIDENT}.charts.md").read_text(encoding="utf-8")
    assert f"./{INCIDENT}.images/{drawn}.png" in page


def test_audit_commit_with_no_charts_writes_no_page(tmp_path):
    assert audit._add_charts(tmp_path, Path("audit/x-1.jsonl"), "x-1", "UTC") == 0  # pylint: disable=protected-access
    assert not (tmp_path / "audit").exists()


def test_gc_counts_an_incidents_chart_records_as_its_files(tmp_path, monkeypatch):
    open_incident()
    digest = nagios(tmp_path, monkeypatch, INCIDENT)["sha256"]
    files = state_gc.files_of(tmp_path / "state" / "sre-harness", INCIDENT)
    assert chart_records.charts_dir(INCIDENT) / f"{digest}.json" in files
    assert chart_records.charts_dir(INCIDENT) / f"{digest}.png" in files


def test_a_question_may_draw_but_not_note():
    rules = chat_policy.question_rules({})
    note_rule = f"Bash(uv run {chat_policy.SCRIPTS / 'chart.py'} note *)"
    assert note_rule in rules["deny"]
    assert f"Bash(uv run {chat_policy.SCRIPTS / 'chart.py'} *)" in rules["allow"]
    assert note_rule not in chat_policy.rules({})["deny"]
