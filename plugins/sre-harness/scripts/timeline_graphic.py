#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["jsonschema>=4.21", "pyyaml>=6", "matplotlib>=3.8"]
# ///
"""Draw an incident's timeline graphic: its phases and milestones as one PNG.

The graphic shows the phases as coloured bands on one time axis, and the
milestones on it: Detected, each phase change, each milestone entry of the
timeline, and Resolved. Each milestone carries a short label, its time from
Detected (T+) and the time since the milestone before it (+); a phase change
also carries the severity at that moment. Other entry types are left off.

Text drawn into an image passes no later filter, so every label is cut to one
short line and redacted first. A label redaction would change is drawn as
'[redacted]' instead of being half masked.

Commands:
  render  read the incident's record and timeline, and draw it
  draw    draw a model a caller already built and redacted (the chat gateway)

Usage:
  timeline_graphic.py render --incident <id> -o <file.png>
  timeline_graphic.py draw --model <model.json> -o <file.png>

The output of render follows chart.py's rule (the site's evidence directory or
the system temp directory); draw writes only under the system temp directory.
Prints one JSON line with the file written. Exit codes: 0 drawn, 2 refused or
failed.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import redact
import sre_common
import timeline
from sre_common import SiteError, guarded, iso_utc, load_site, parse_utc, utc_now

PHASES = ("Establishing picture", "Diagnosing", "Mitigating", "Verifying", "Resolved")
# Okabe-Ito: told apart with any common colour-vision deficiency. Resolved is the green.
COLOURS = {
    "Establishing picture": "#E69F00",
    "Diagnosing": "#56B4E9",
    "Mitigating": "#D55E00",
    "Verifying": "#CC79A7",
    "Resolved": "#009E73",
}
OTHER_COLOUR = "#999999"
MAX_LABEL = 40
MAX_MILESTONES = 40
REDACTED = "[redacted]"
# Under this long a duration is shown to the second.
SECONDS_BELOW = 600
# 1600 x 500 points, written at twice the resolution so it stays sharp when Slack scales it.
FIGURE_SIZE = (16, 5)
DPI = 100
SCALE = 2

Scrub = Callable[[str], str]


def env_scrub() -> Scrub:
    """Redaction for a standalone run: secret-shaped text and this process's credential variables."""
    secrets = redact.env_secrets()
    return lambda text: redact.redact_text(text, secrets, limit=None, digest=False)


def safe_label(text: str, scrub: Scrub) -> str:
    """One short line of printable text that redaction leaves alone, or '[redacted]'.

    The whole first line is checked before it is cut, so a secret that the cut
    would split is still found.
    """
    first = (text or "").strip().split("\n", 1)[0]
    line = " ".join("".join(char if char.isprintable() else " " for char in first).split())
    if not line:
        return ""
    if scrub(line) != line:
        return REDACTED
    return line if len(line) <= MAX_LABEL else line[: MAX_LABEL - 1].rstrip() + "…"


def _in_seconds(minutes: float) -> bool:
    return round(minutes * 60) < SECONDS_BELOW


def _seconds_text(total: int) -> str:
    mins, secs = divmod(total, 60)
    return f"{mins}m{secs:02d}s" if mins else f"{secs}s"


def _minutes_text(total: int) -> str:
    days, rest = divmod(total, 1440)
    hours, mins = divmod(rest, 60)
    if days:
        return f"{days}d{hours}h"
    if hours:
        return f"{hours}h{mins:02d}m"
    return f"{mins}m"


def span(minutes: float) -> str:
    """A duration people read at a glance: '35s', '4m05s', '42m', '3h05m', '2d4h'."""
    minutes = max(minutes, 0.0)
    if _in_seconds(minutes):
        return _seconds_text(round(minutes * 60))
    return _minutes_text(round(minutes))


def _minutes(later: datetime, earlier: datetime) -> float:
    return (later - earlier).total_seconds() / 60


def offset(at: datetime, zero: datetime) -> str:
    """Time from Detected, 'T+42m' (or 'T-5m' for something seen before the record was opened)."""
    minutes = _minutes(at, zero)
    return f"T-{span(-minutes)}" if minutes < 0 else f"T+{span(minutes)}"


def _phase_changes(entries: list[dict[str, Any]]) -> list[tuple[datetime, str, str | None]]:
    """(when, phase, severity) for each phase-change milestone, oldest first."""
    changes = []
    for entry in entries:
        if entry.get("type") != "milestone":
            continue
        found = timeline.PHASE_ENTRY.match((entry.get("text") or "").strip())
        if found and found.group("phase") in PHASES:
            changes.append((parse_utc(entry["at"]), found.group("phase"), found.group("severity")))
    return sorted(changes, key=lambda change: change[0])


def _bands(start: datetime, end: datetime, changes: list[tuple[datetime, str, str | None]]) -> list[dict[str, Any]]:
    """Consecutive phase bands from Detected to the end, each phase change starting the next."""
    bands: list[dict[str, Any]] = []
    phase, since = PHASES[0], start
    for changed, new_phase, _severity in changes:
        when = min(max(changed, start), end)
        if new_phase == phase:
            continue
        if when > since:
            bands.append({"phase": phase, "start": iso_utc(since), "end": iso_utc(when)})
        phase, since = new_phase, when
    if end > since or not bands:
        bands.append({"phase": phase, "start": iso_utc(since), "end": iso_utc(end)})
    return bands


def _phase_totals(bands: list[dict[str, Any]], zero: datetime, end: datetime) -> dict[str, str]:
    """Time spent in each phase, adding up exactly to the incident's duration.

    Each band edge is rounded as a time from Detected, and a band is the difference of its edges, so no
    rounding is lost between bands. The unit follows the whole incident: seconds only while it is short.
    """
    short = _in_seconds(_minutes(end, zero))
    scale = 60 if short else 1
    totals: dict[str, int] = {}
    for band in bands:
        first, last = (round(_minutes(parse_utc(band[edge]), zero) * scale) for edge in ("start", "end"))
        totals[band["phase"]] = totals.get(band["phase"], 0) + last - first
    text = _seconds_text if short else _minutes_text
    return {phase: text(total) for phase, total in totals.items()}


def build_model(  # pylint: disable=too-many-locals
    state: dict[str, Any], entries: list[dict[str, Any]], now: datetime, timezone: str, scrub: Scrub
) -> dict[str, Any]:
    """Everything the graphic shows, as plain data with every label already safe to draw."""
    zero = parse_utc(state["opened_at"])
    resolved_at = parse_utc(state["resolved_at"]) if state.get("resolved_at") else None
    end = max(resolved_at or now, zero)
    changes = _phase_changes(entries)
    bands = _bands(zero, end, changes)

    points: list[tuple[datetime, str, str, str | None]] = [(zero, "detected", "Detected", None)]
    for entry in entries:
        if entry.get("type") != "milestone":
            continue
        text = (entry.get("text") or "").strip()
        found = timeline.PHASE_ENTRY.match(text)
        if found and found.group("phase") in PHASES:
            points.append((parse_utc(entry["at"]), "phase", f"Phase → {found.group('phase')}", found.group("severity")))
        else:
            points.append((parse_utc(entry["at"]), "milestone", text, None))
    if resolved_at is not None:
        points.append((resolved_at, "resolved", "Resolved", None))
    points.sort(key=lambda point: point[0])
    if len(points) > MAX_MILESTONES:
        # Keep the first and the most recent ones: the start and where it is now matter most.
        points = points[:1] + points[-(MAX_MILESTONES - 1) :]

    milestones = []
    previous: datetime | None = None
    for at, kind, text, severity in points:
        milestones.append(
            {
                "at": iso_utc(at),
                "kind": kind,
                "label": safe_label(text, scrub) or kind.capitalize(),
                "t_plus": offset(at, zero),
                "delta": f"+{span(_minutes(at, previous))}" if previous is not None else "",
                "severity": severity,
            }
        )
        previous = at

    phase = "Resolved" if resolved_at is not None else (bands[-1]["phase"] if bands else PHASES[0])
    stamp = end.astimezone(ZoneInfo(timezone)).strftime("%d %b %H:%M %Z")
    severity = state.get("severity") or "severity not set"
    return {
        "v": 1,
        "incident": safe_label(state["id"], scrub),
        "drill": bool(state.get("drill")),
        "severity": safe_label(severity, scrub),
        "phase": phase,
        "duration": span(_minutes(end, zero)),
        "as_of": ("resolved " if resolved_at is not None else "as of ") + stamp,
        "timezone": timezone,
        "start": iso_utc(zero),
        "end": iso_utc(end),
        "bands": bands,
        "totals": _phase_totals(bands, zero, end),
        "milestones": milestones,
    }


def _text(item: Any, limit: int = MAX_LABEL + 1) -> str:
    """A model string as drawn: a model from a file is cut again, whoever built it."""
    return str(item or "")[:limit]


def draw(model: dict[str, Any], out: Path) -> None:  # pylint: disable=too-many-locals
    """The PNG: phase bands on one axis, milestones staggered above and below it."""
    import matplotlib  # noqa: PLC0415  pylint: disable=import-outside-toplevel

    matplotlib.use("Agg")
    import matplotlib.dates as mdates  # noqa: PLC0415  pylint: disable=import-outside-toplevel
    import matplotlib.pyplot as plt  # noqa: PLC0415  pylint: disable=import-outside-toplevel
    from matplotlib.patches import Patch  # noqa: PLC0415  pylint: disable=import-outside-toplevel

    zone = ZoneInfo(str(model.get("timezone") or "UTC"))
    start, end = parse_utc(model["start"]), parse_utc(model["end"])
    if end <= start:
        end = start + timedelta(minutes=1)
    figure, axes = plt.subplots(figsize=FIGURE_SIZE, dpi=DPI)
    for band in model.get("bands", []):
        left, right = parse_utc(band["start"]), parse_utc(band["end"])
        colour = COLOURS.get(band["phase"], OTHER_COLOUR)
        axes.barh(0, right - left, left=left, height=0.22, color=colour, edgecolor="white", linewidth=1)

    levels = (0.42, -0.42, 0.78, -0.78)
    for index, milestone in enumerate(model.get("milestones", [])[:MAX_MILESTONES]):
        at = parse_utc(milestone["at"])
        level = levels[index % len(levels)]
        colour = COLOURS.get("Resolved") if milestone.get("kind") == "resolved" else "#333333"
        axes.vlines(at, 0, level * 0.82, color=colour, linewidth=0.8, alpha=0.7)
        axes.plot([at], [0], marker="o", color=colour, markersize=5, zorder=3)
        parts = (_text(milestone.get("t_plus"), 12), _text(milestone.get("delta"), 12))
        stats = " · ".join(part for part in parts if part)
        if milestone.get("severity"):
            stats += f" · {_text(milestone['severity'], 4)}"
        axes.annotate(
            f"{_text(milestone.get('label'))}\n{stats}",
            (at, level),
            ha="center",
            va="bottom" if level > 0 else "top",
            fontsize=8,
            color="#222222",
            bbox={"boxstyle": "round,pad=0.25", "facecolor": "white", "edgecolor": "#cccccc", "linewidth": 0.6},
        )

    margin = (end - start) * 0.06
    axes.set_xlim(start - margin, end + margin)
    axes.set_ylim(-1.15, 1.15)
    axes.yaxis.set_visible(False)
    for side in ("left", "right", "top"):
        axes.spines[side].set_visible(False)
    # Tick spacing follows the time shown, down to seconds; the date is written once, beside the axis.
    locator = mdates.AutoDateLocator(tz=zone)
    formats = ["%Y", "%b", "%d %b", "%H:%M", "%H:%M", ":%S"]
    axes.xaxis.set_major_locator(locator)
    axes.xaxis.set_major_formatter(mdates.ConciseDateFormatter(locator, tz=zone, formats=formats))
    axes.set_xlabel(f"time ({zone.key})", fontsize=8)
    axes.tick_params(axis="x", labelsize=8)
    axes.xaxis.get_offset_text().set_fontsize(8)
    axes.grid(True, axis="x", alpha=0.2)

    header = " · ".join(
        _text(model.get(key), 30) for key in ("incident", "severity", "phase", "duration") if model.get(key)
    )
    axes.set_title(header, fontsize=12, loc="left", fontweight="bold")
    figure.text(0.99, 0.97, _text(model.get("as_of"), 40), ha="right", va="top", fontsize=8, color="#555555")
    if model.get("drill"):
        figure.text(
            0.5, 0.97, "DRILL", ha="center", va="top", fontsize=14, fontweight="bold", color="white",
            bbox={"boxstyle": "round,pad=0.3", "facecolor": "#B00020", "edgecolor": "none"},
        )  # fmt: skip
    totals = model.get("totals") or {}
    legend = [
        Patch(color=COLOURS.get(phase, OTHER_COLOUR), label=f"{phase} {_text(totals[phase], 10)}")
        for phase in PHASES
        if phase in totals
    ]
    if legend:
        axes.legend(handles=legend, loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=len(legend), fontsize=8,
                    frameon=False)  # fmt: skip
    figure.tight_layout()
    figure.savefig(out, format="png", dpi=DPI * SCALE)
    plt.close(figure)


def temp_output(raw: str) -> Path:
    """An output path for draw: a .png under the system temp directory, and nowhere else."""
    path = Path(raw).expanduser()
    resolved = path.resolve()
    root = Path(tempfile.gettempdir()).resolve()
    if path.suffix.lower() != ".png" or root not in resolved.parents:
        raise SiteError(f"draw writes only a .png under {root}")
    if resolved.exists() and (resolved.is_symlink() or not resolved.is_file()):
        raise SiteError(f"{resolved} exists and is not a regular file")
    return resolved


def cmd_render(args: argparse.Namespace) -> int:
    import chart  # noqa: PLC0415  pylint: disable=import-outside-toplevel

    _site_root, doc = load_site(args.site)
    out = chart.output_path(args.output, doc)
    state = sre_common.read_incident_state(args.incident)
    timezone = doc["incident"].get("timezone") or "UTC"
    entries = timeline.fetch(state, doc["incident"].get("responders"))
    model = build_model(state, entries, utc_now(), timezone, env_scrub())
    draw(model, out)
    print(json.dumps({"file": str(out), "milestones": len(model["milestones"])}))
    return 0


def cmd_draw(args: argparse.Namespace) -> int:
    out = temp_output(args.output)
    try:
        model = json.loads(Path(args.model).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SiteError(f"cannot read the model: {type(exc).__name__}") from exc
    if not isinstance(model, dict) or model.get("v") != 1:
        raise SiteError("the model is not a version 1 timeline model")
    draw(model, out)
    print(json.dumps({"file": str(out), "milestones": len(model.get("milestones", []))}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--site", help="site repository path")
    parser.add_argument("--incident", help="<repo-alias>-<number>; default is the current incident")
    sub = parser.add_subparsers(dest="command", required=True)
    render = sub.add_parser("render", help="draw an incident's timeline graphic", allow_abbrev=False)
    render.add_argument("-o", "--output", required=True, help="the .png to write")
    render.set_defaults(run=cmd_render)
    drawer = sub.add_parser("draw", help="draw a prepared model", allow_abbrev=False)
    drawer.add_argument("--model", required=True, help="the model, as JSON")
    drawer.add_argument("-o", "--output", required=True, help="the .png to write, under the temp directory")
    drawer.set_defaults(run=cmd_draw)
    sre_common.incident_after_subcommand(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    args = build_parser().parse_args(argv)
    return guarded(lambda: args.run(args))


if __name__ == "__main__":
    sys.exit(main())
