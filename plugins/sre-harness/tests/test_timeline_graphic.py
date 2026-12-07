"""Tests for timeline_graphic.py: the model it draws, the label rule, and the PNG it writes."""

from __future__ import annotations

import json
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import incident
import matplotlib.axes
import matplotlib.figure
import pytest
import redact
import timeline
import timeline_graphic as tg
from sre_common import SiteError, iso_utc

ZERO = datetime(2026, 12, 7, 2, 0, tzinfo=UTC)
TZ = "Australia/Brisbane"


def at(minutes: float) -> str:
    return iso_utc(ZERO + timedelta(minutes=minutes))


def entry(kind: str, text: str, minutes: float) -> dict:
    return {"type": kind, "at": at(minutes), "text": text, "author": "agent"}


def phase(name: str, minutes: float, severity: str | None = "P2") -> dict:
    return entry("milestone", timeline.phase_text(name, severity), minutes)


def state(**extra) -> dict:
    return {"id": "incidents-41", "severity": "P2", "opened_at": at(0), "drill": False, **extra}


def keep(text: str) -> str:
    return text


def model(entries, now_minutes=120.0, scrub=keep, **extra):
    return tg.build_model(state(**extra), entries, ZERO + timedelta(minutes=now_minutes), TZ, scrub)


def test_phases_match_incident_py():
    assert tg.PHASES == incident.PHASES
    assert set(tg.COLOURS) == set(incident.PHASES)


def test_phase_text_round_trips():
    found = timeline.PHASE_ENTRY.match(timeline.phase_text("Diagnosing", "P1"))
    assert found and found.group("phase") == "Diagnosing" and found.group("severity") == "P1"
    bare = timeline.PHASE_ENTRY.match(timeline.phase_text("Verifying", None))
    assert bare and bare.group("severity") is None


def test_bands_follow_phase_changes_and_the_open_band_ends_now():
    built = model([phase("Diagnosing", 10), entry("milestone", "Cause found", 30), phase("Mitigating", 45)])
    assert [(band["phase"], band["start"], band["end"]) for band in built["bands"]] == [
        ("Establishing picture", at(0), at(10)),
        ("Diagnosing", at(10), at(45)),
        ("Mitigating", at(45), at(120)),
    ]
    assert built["totals"] == {"Establishing picture": "10m", "Diagnosing": "35m", "Mitigating": "1h15m"}
    assert built["phase"] == "Mitigating"
    assert built["duration"] == "2h00m"
    assert built["as_of"].startswith("as of 07 Dec 14:00 AEST")


def test_milestones_carry_offsets_deltas_and_phase_severity():
    built = model([phase("Diagnosing", 10, "P1"), entry("milestone", "Cause found", 42), entry("action", "x", 50)])
    rows = [(m["kind"], m["label"], m["t_plus"], m["delta"], m["severity"]) for m in built["milestones"]]
    assert rows == [
        ("detected", "Detected", "T+0s", "", None),
        ("phase", "Phase → Diagnosing", "T+10m", "+10m", "P1"),
        ("milestone", "Cause found", "T+42m", "+32m", None),
    ]


def test_resolved_incident_ends_at_resolution_and_marks_it():
    built = model([phase("Diagnosing", 10)], now_minutes=600, resolved_at=at(90))
    assert built["end"] == at(90)
    assert built["phase"] == "Resolved"
    assert built["milestones"][-1]["kind"] == "resolved"
    assert built["milestones"][-1]["delta"] == "+1h20m"
    assert built["as_of"].startswith("resolved ")


def test_no_phase_entries_is_one_band():
    built = model([])
    assert [band["phase"] for band in built["bands"]] == ["Establishing picture"]
    assert [m["kind"] for m in built["milestones"]] == ["detected"]


def test_out_of_order_and_backdated_entries():
    built = model([phase("Mitigating", 60), phase("Diagnosing", 20), entry("milestone", "Seen earlier", -5)])
    assert [band["phase"] for band in built["bands"]] == ["Establishing picture", "Diagnosing", "Mitigating"]
    assert built["milestones"][0]["t_plus"] == "T-5m00s"


def test_repeated_phase_does_not_split_a_band():
    built = model([phase("Diagnosing", 10), phase("Diagnosing", 20)])
    assert [band["phase"] for band in built["bands"]] == ["Establishing picture", "Diagnosing"]


def test_too_many_milestones_keeps_first_and_latest():
    built = model([entry("milestone", f"m{i}", i) for i in range(1, 60)])
    labels = [m["label"] for m in built["milestones"]]
    assert len(labels) == tg.MAX_MILESTONES
    assert labels[0] == "Detected" and labels[-1] == "m59"


def test_span_formats():
    assert [tg.span(m) for m in (0, 42, 125, 1500)] == ["0s", "42m", "2h05m", "1d1h"]
    seconds = (35, 59, 60, 65, 599, 599.6, 600)
    assert [tg.span(s / 60) for s in seconds] == ["35s", "59s", "1m00s", "1m05s", "9m59s", "10m", "10m"]


def seconds(value: str) -> int:
    """'4m05s' or '35s' back to seconds."""
    mins, _, rest = value.rpartition("m")
    return int(mins or 0) * 60 + int(rest.rstrip("s") or 0)


def test_short_phases_and_gaps_show_seconds():
    built = model([phase("Diagnosing", 0.5), entry("milestone", "Seen", 0.7)], now_minutes=2)
    assert built["totals"]["Establishing picture"] == "30s"
    assert built["milestones"][2]["delta"] == "+12s"


def test_short_incident_totals_add_up_to_the_duration():
    # The drill that found it: three short phases and a long one showed 1m + 0m + 0m + 5m against "5m".
    changes = [phase("Diagnosing", 27.4 / 60), phase("Mitigating", 37.4 / 60), phase("Verifying", 45.4 / 60)]
    built = model(changes, resolved_at=at(324.4 / 60))
    assert built["duration"] == "5m24s"
    assert sum(seconds(total) for total in built["totals"].values()) == seconds(built["duration"])


def test_long_incident_totals_add_up_to_the_duration():
    # Rounded one at a time, three phases of 20m30s would not add up to the whole.
    built = model([phase("Diagnosing", 20.5), phase("Mitigating", 41)], now_minutes=61.5)
    assert built["duration"] == "1h02m"
    assert sum(int(total.rstrip("m")) for total in built["totals"].values()) == 62


@pytest.mark.parametrize("minutes", [0.5, 3, 8, 45, 300, 3000])
def test_axis_tick_labels_differ(tmp_path, monkeypatch, minutes):
    labels: list[str] = []
    original = matplotlib.figure.Figure.savefig

    def spy(figure, *args, **kwargs):
        original(figure, *args, **kwargs)
        labels.extend(tick.get_text() for tick in figure.axes[0].get_xticklabels() if tick.get_text())

    monkeypatch.setattr(matplotlib.figure.Figure, "savefig", spy)
    tg.draw(model([], now_minutes=minutes), tmp_path / "axis.png")
    # Clock times may come round again (each minute, each day), but never on neighbouring ticks.
    assert len(labels) > 1 and all(left != right for left, right in zip(labels, labels[1:], strict=False)), labels


def test_label_is_one_short_line():
    label = tg.safe_label("A very long milestone text that goes on and on well past the limit\nsecond line", keep)
    assert "\n" not in label and len(label) <= tg.MAX_LABEL and label.endswith("…")


def test_label_redaction_replaces_the_whole_label():
    scrub = tg.env_scrub()
    secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    assert redact.redact_text(secret, {}, limit=None, digest=False) != secret, "test needs a secret-shaped value"
    assert tg.safe_label(f"Rotated {secret} after leak", scrub) == tg.REDACTED
    # A secret past the cut is still caught: the whole line is checked first.
    assert tg.safe_label("x" * 60 + " " + secret, scrub) == tg.REDACTED
    assert tg.safe_label("Cause found", scrub) == "Cause found"


def test_a_secret_never_reaches_the_drawing(monkeypatch):
    secret = "s3cr3t-value-for-the-test-0123456789"
    monkeypatch.setenv("EXAMPLE_API_TOKEN", secret)
    built = model([entry("milestone", f"Used {secret} to log in", 5)], scrub=tg.env_scrub())
    assert secret not in json.dumps(built)
    assert tg.REDACTED in [m["label"] for m in built["milestones"]]

    drawn: list[str] = []
    original = matplotlib.axes.Axes.annotate

    def spy(self, text, *args, **kwargs):
        drawn.append(text)
        return original(self, text, *args, **kwargs)

    monkeypatch.setattr(matplotlib.axes.Axes, "annotate", spy)
    out = Path(tempfile.gettempdir()) / "tg-secret-test.png"
    tg.draw(built, out)
    assert drawn and not any(secret in text for text in drawn)
    out.unlink()


def test_draw_writes_a_png(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    built = model([phase("Diagnosing", 10), entry("milestone", "Cause found", 42)], drill=True, resolved_at=at(80))
    source = tmp_path / "model.json"
    source.write_text(json.dumps(built), encoding="utf-8")
    out = tmp_path / "timeline.png"
    assert tg.main(["draw", "--model", str(source), "-o", str(out)]) == 0
    data = out.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
    assert (width, height) == (1600 * tg.SCALE, 500 * tg.SCALE)


def test_draw_refuses_outside_temp_and_bad_models(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
    (tmp_path / "tmp").mkdir()
    with pytest.raises(SiteError):
        tg.temp_output(str(tmp_path / "elsewhere.png"))
    with pytest.raises(SiteError):
        tg.temp_output(str(tmp_path / "tmp" / "x.svg"))
    bad = tmp_path / "tmp" / "model.json"
    bad.write_text(json.dumps({"v": 2}), encoding="utf-8")
    assert tg.main(["draw", "--model", str(bad), "-o", str(tmp_path / "tmp" / "x.png")]) == 2
