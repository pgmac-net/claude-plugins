"""Chart records and the charts page of an incident (homelabia#451, ADR 0031).

A chart chart.py draws for an incident is kept in the harness state, with a record of how it was drawn: the
query or graph, the window, the source. The script writes that part; the agent cannot. Once the agent has
looked at a chart it adds what the chart shows and what it concludes ('chart.py note'). An image drawn some
other way (sargraph, a screenshot) and shared in chat gets a record from 'note' alone, with the agent's own
word on where it came from.

audit.py commit renders every record, and every image the gateway posted for the incident, into
<id>.charts.md beside the log and its <id>.images/ folder. The page is private like the log: queries and
labels appear as drawn. Nothing here reaches the public tracking issue; the agent writes its own timeline
entry when a chart changes what it believes.

Standard library only, besides the harness's own modules: audit.py imports this at close-out.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import audit_hook
import image_files
import redact
import sre_common
from sre_common import SiteError

MAX_TEXT = 1000
MAX_TITLE = 200
# What 'chart.py note' writes or clears, with the most characters each may hold.
NOTE_FIELDS = {"shows": MAX_TEXT, "conclusion": MAX_TEXT, "source": MAX_TEXT, "how": MAX_TEXT, "title": MAX_TITLE}
FULL_DIGEST = re.compile(r"^[0-9a-f]{64}$")
PREFIX = re.compile(r"^[0-9a-f]{8,64}$")
RECORD_NAME = re.compile(r"^([0-9a-f]{64})\.json$")
DRAWN_KINDS = ("prom", "nagios")
# Characters that would make agent text into Markdown structure, links, images or HTML on the page.
MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]<>#|!~{}()])")


# --- where records live -------------------------------------------------------------------


def charts_dir(incident_id: str) -> Path:
    """Where one incident's chart records and drawn charts are kept until audit.py commit takes them."""
    if not sre_common.INCIDENT_ID.fullmatch(incident_id):
        raise SiteError(f"'{incident_id}' is not an incident id; expected <repo-alias>-<number>")
    return sre_common.state_dir() / "charts" / incident_id


def _write_private(path: Path, data: bytes) -> None:
    """Write a file only its owner can read, in a directory only its owner can enter."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    if path.is_symlink():
        raise SiteError(f"{path} is a link; not writing through it")
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(handle, data)
    finally:
        os.close(handle)


def _write_record(incident_id: str, record: dict[str, Any]) -> None:
    path = charts_dir(incident_id) / f"{record['sha256']}.json"
    _write_private(path, (json.dumps(record, sort_keys=True, indent=1) + "\n").encode())


def _read_record(path: Path) -> dict[str, Any] | None:
    """One record file, or None when it is not a regular file holding a record of its own name."""
    match = RECORD_NAME.fullmatch(path.name)
    if not match or path.is_symlink() or not path.is_file():
        return None
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict) or record.get("sha256") != match.group(1):
        return None
    return record


def load_records(incident_id: str) -> dict[str, dict[str, Any]]:
    """Every readable record of an incident, by sha256."""
    directory = charts_dir(incident_id)
    if not directory.is_dir() or directory.is_symlink():
        return {}
    found = {}
    for path in sorted(directory.glob("*.json")):
        record = _read_record(path)
        if record is not None:
            found[record["sha256"]] = record
    return found


def posted_images(incident_id: str) -> dict[str, Path]:
    """The images the gateway posted for an incident (ADR 0027), by sha256: those were shown in chat."""
    directory = image_files.incident_images_dir(incident_id)
    if not directory.is_dir() or directory.is_symlink():
        return {}
    found = {}
    for path in sorted(directory.iterdir()):
        digest, _, kind = path.name.partition(".")
        if FULL_DIGEST.fullmatch(digest) and kind in image_files.TYPES and path.is_file() and not path.is_symlink():
            found[digest] = path
    return found


def kept_charts(incident_id: str) -> dict[str, Path]:
    """The PNGs chart.py kept for an incident, by sha256, whether or not they were shown."""
    directory = charts_dir(incident_id)
    if not directory.is_dir() or directory.is_symlink():
        return {}
    found = {}
    for path in sorted(directory.glob("*.png")):
        digest = path.name.removesuffix(".png")
        if FULL_DIGEST.fullmatch(digest) and path.is_file() and not path.is_symlink():
            found[digest] = path
    return found


# --- which incident --------------------------------------------------------------------------


def incident_for_writing(explicit: str | None) -> dict[str, Any] | None:
    """The incident a chart is kept for, or None when it is kept for none.

    Named with --incident, it must exist and may be written by this session (an unattended triage writes only
    to the record it opened). Not named: outside chat, the current incident if there is one; under the gateway,
    none, because the current pointer is shared by every session. A read-only session writes to no incident.
    """
    if sre_common.read_only():
        if explicit:
            raise SiteError("this session is read-only; a chart cannot be kept for an incident from it")
        return None
    if explicit:
        charts_dir(explicit)  # the id's shape, before it names a path
        state = sre_common.read_incident_state(explicit)
    elif sre_common.from_chat():
        return None
    else:
        try:
            state = sre_common.read_incident_state(None)
        except SiteError:
            return None
    if audit_hook.is_closed(state["id"]):
        # The charts page went with the log; a record written now would never reach it.
        if explicit:
            raise SiteError(f"the audit log of {state['id']} is committed with its charts page; nothing more is kept")
        return None
    sre_common.check_triage_write(state)
    return state


def incident_for_reading(explicit: str | None) -> dict[str, Any]:
    """The incident whose charts are listed: named, or the current one outside chat."""
    if explicit:
        charts_dir(explicit)
    return sre_common.read_incident_state(explicit)


# --- writing ---------------------------------------------------------------------------------


def clean_text(text: str, doc: dict[str, Any], limit: int = MAX_TEXT) -> str:
    """Agent text for a record: one paragraph of printable text, secrets redacted, at most 'limit' characters."""
    flat = " ".join("".join(char if char.isprintable() else " " for char in text).split())
    if not flat:
        raise SiteError("the text is empty")
    env_values = redact.env_secrets(extra_names=sre_common.credential_names(doc))
    return redact.redact_text(flat, env_values, limit=limit, digest=False)


def redacted(value: Any, env_values: dict[str, str]) -> Any:
    """Every string in a provenance value redacted, nested dicts included; other values as they are."""
    if isinstance(value, str):
        return redact.redact_text(value, env_values, limit=None)
    if isinstance(value, dict):
        return {key: redacted(item, env_values) for key, item in value.items()}
    return value


def unique_title(incident_id: str, title: str, digest: str) -> str:
    """'title', numbered when another image of the incident already has it, so the timeline can name one chart."""
    taken = {record.get("title") for other, record in load_records(incident_id).items() if other != digest}
    candidate, number = title, 1
    while candidate in taken:
        number += 1
        suffix = f" ({number})"
        candidate = title[: MAX_TITLE - len(suffix)] + suffix
    return candidate


def _name(record: dict[str, Any], incident_id: str, title: str, digest: str) -> None:
    """Store 'title' made unique, keeping what was given when numbering changed it (the page says so)."""
    record["title"] = unique_title(incident_id, title, digest)
    if record["title"] != title:
        record["given_title"] = title
    else:
        record.pop("given_title", None)


def keep_drawn(incident_id: str, data: bytes, provenance: dict[str, Any], doc: dict[str, Any]) -> str:
    """Keep a chart chart.py drew, with its provenance. Returns its sha256.

    The provenance holds what was typed (a query, a host, a title) and site URLs; every string in it is
    redacted before it is stored, so a secret pasted into a query never reaches the page. Drawing the same
    image again keeps what the agent already wrote about it, the first time it was drawn, and its title with the
    command and window that go with it, so the redraw command never disagrees with the heading.
    """
    digest = hashlib.sha256(data).hexdigest()
    if image_files.sniff(data[:16]) != "png":
        raise SiteError("chart.py keeps only the PNGs it drew")
    env_values = redact.env_secrets(extra_names=sre_common.credential_names(doc))
    _write_private(charts_dir(incident_id) / f"{digest}.png", data)
    earlier = load_records(incident_id).get(digest) or {}
    record = {**redacted(provenance, env_values), "sha256": digest, "type": "png", "incident": incident_id}
    for field in ("drawn_at", "shows", "conclusion", "noted_at"):
        if earlier.get(field):
            record[field] = earlier[field]
    if earlier.get("kind") in DRAWN_KINDS and earlier.get("title"):
        record.update({key: earlier[key] for key in ("title", "given_title", "how", "window") if key in earlier})
    elif record.get("title"):
        _name(record, incident_id, record["title"], digest)
    _write_record(incident_id, record)
    return digest


def resolve_digest(incident_id: str, given: str) -> str:
    """The full sha256 that 'given' names among the incident's charts and posted images.

    A prefix of at least 8 hex characters must match exactly one. A full digest is taken even when no image is
    known yet: the gateway posts a shared image a moment after share.py prints its digest.
    """
    value = given.strip().lower()
    if not PREFIX.fullmatch(value):
        raise SiteError("name the image by its sha256, or at least its first 8 hex characters")
    if FULL_DIGEST.fullmatch(value):
        return value
    known = set(load_records(incident_id)) | set(posted_images(incident_id))
    matches = sorted(digest for digest in known if digest.startswith(value))
    if not matches:
        raise SiteError(f"no chart or shared image of {incident_id} starts with {value}; give the full sha256")
    if len(matches) > 1:
        raise SiteError(f"{value} matches {len(matches)} images of {incident_id}; give more of the sha256")
    return matches[0]


def note(  # noqa: PLR0913  pylint: disable=too-many-arguments
    incident_id: str,
    given: str,
    doc: dict[str, Any],
    *,
    shows: str | None = None,
    conclusion: str | None = None,
    source: str | None = None,
    how: str | None = None,
    title: str | None = None,
    clear: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Write what an image shows, what it concludes and, for an image chart.py did not draw, how and from what
    it was made.

    Each field given replaces the one before and each named in 'clear' is removed; the rest are kept. A field
    cannot be both. A chart chart.py drew keeps the provenance the script recorded: the agent can neither
    restate it nor remove it. Clearing needs an existing record, so a wrong digest never makes an empty one.
    """
    given_values = {"shows": shows, "conclusion": conclusion, "source": source, "how": how, "title": title}
    setting = {field for field, value in given_values.items() if value is not None}
    if not setting and not clear:
        raise SiteError("say what the image shows (--shows), what it concludes (--conclusion) or where it came from")
    unknown = sorted(set(clear) - set(NOTE_FIELDS))
    if unknown:
        raise SiteError(f"cannot clear {', '.join(unknown)}; only {', '.join(NOTE_FIELDS)}")
    both = sorted(setting & set(clear))
    if both:
        raise SiteError(f"{', '.join(both)} is both set and cleared; setting a field already replaces it")
    digest = resolve_digest(incident_id, given)
    record = load_records(incident_id).get(digest)
    if record is None:
        if clear:
            raise SiteError(f"nothing to clear: no record for {digest[:12]} in {incident_id}")
        record = {"sha256": digest, "incident": incident_id, "kind": "other"}
    drawn = record.get("kind") in DRAWN_KINDS
    if drawn and (setting | set(clear)) & {"source", "how", "title"}:
        raise SiteError(
            "chart.py drew this chart and recorded its source, title and how; only --shows and --conclusion"
        )
    for field in clear:
        record.pop(field, None)
        if field == "title":
            record.pop("given_title", None)
    for field, value in given_values.items():
        if value is not None:
            record[field] = clean_text(value, doc, NOTE_FIELDS[field])
    if title is not None:
        _name(record, incident_id, record["title"], digest)
    record["noted_at"] = sre_common.iso_utc(sre_common.utc_now())
    _write_record(incident_id, record)
    return record


# --- reading ---------------------------------------------------------------------------------


def entries(incident_id: str) -> list[dict[str, Any]]:
    """Every image of the incident, a record merged with whether it was shown and where its bytes are, in order."""
    records = load_records(incident_id)
    posted = posted_images(incident_id)
    kept = kept_charts(incident_id)
    found = []
    for digest in set(records) | set(posted):
        record = dict(records.get(digest) or {"sha256": digest, "kind": "other"})
        image = posted.get(digest) or kept.get(digest)
        record["shown"] = digest in posted
        record["image"] = f"{digest}.{image.name.partition('.')[2]}" if image else None
        if not record.get("drawn_at") and image is not None:
            record["seen_at"] = sre_common.iso_utc(datetime.fromtimestamp(image.stat().st_mtime, UTC))
        found.append(record)
    return sorted(found, key=_order)


def _order(record: dict[str, Any]) -> tuple[str, str]:
    return (record.get("drawn_at") or record.get("seen_at") or record.get("noted_at") or "~", record["sha256"])


def listing(incident_id: str) -> list[dict[str, Any]]:
    """One line per image, for the close-out step: what is still to be described."""
    return [
        {
            "sha256": record["sha256"][:12],
            "title": record.get("title") or "",
            "kind": record.get("kind", "other"),
            "shown": record["shown"],
            "described": bool(record.get("shows")),
            "concluded": bool(record.get("conclusion")),
            "source_known": record.get("kind") in DRAWN_KINDS or bool(record.get("source")),
            "how_known": record.get("kind") in DRAWN_KINDS or bool(record.get("how")),
            # Where chart.py wrote it: the agent's copy to look at and, for the review, to copy from.
            "file": record.get("file"),
        }
        for record in entries(incident_id)
    ]


# --- the page ----------------------------------------------------------------------------------


def md(text: str) -> str:
    """Agent or site text made inert in Markdown: no links, images, HTML, emphasis or headings."""
    return MARKDOWN_SPECIAL.sub(r"\\\1", " ".join(str(text).split()))


def code(text: str) -> str:
    """Text in a code span, which shows it literally."""
    flat = " ".join(str(text).split()).replace("`", "'")
    return f"`{flat}`"


def when(iso: str | None, timezone: str) -> str:
    if not iso:
        return "not recorded"
    try:
        moment = sre_common.parse_utc(iso)
    except ValueError:
        return "not recorded"
    return moment.astimezone(ZoneInfo(timezone)).strftime("%Y-%m-%d %H:%M:%S %Z")


def _how(record: dict[str, Any]) -> str:
    drawn = record.get("kind") in DRAWN_KINDS
    if record.get("how"):
        return code(record["how"]) + ("" if drawn else " (as the agent stated it)")
    return "not recorded" if drawn else "not drawn by chart.py; not stated"


def _source(record: dict[str, Any]) -> str:
    if record.get("source"):
        stated = "" if record.get("kind") in DRAWN_KINDS else " (as the agent stated it)"
        return md(record["source"]) + stated
    return "_not stated_"


def _window(record: dict[str, Any], timezone: str) -> str | None:
    window = record.get("window") or {}
    if record.get("kind") == "prom" and window.get("start"):
        return f"{when(window['start'], timezone)} to {when(window.get('end'), timezone)}, step {window.get('step')} s"
    if record.get("kind") == "nagios" and window.get("period"):
        return f"{md(window['period'])} ending {when(window.get('at'), timezone)}"
    return None


def _entry(number: int, record: dict[str, Any], incident_id: str, timezone: str) -> list[str]:
    title = record.get("title") or f"image {record['sha256'][:12]}"
    # An untitled image is already named by its digest; a titled one gets it too, to cite without doubt.
    suffix = f" · {code(record['sha256'][:8])}" if record.get("title") else ""
    lines = [f"## {number}. {md(title)}{suffix}", ""]
    if record["image"]:
        lines += [f"![{md(title)}](./{incident_id}.images/{record['image']})", ""]
    else:
        lines += ["_The image itself was not kept._", ""]
    drawn = record.get("drawn_at") or record.get("seen_at")
    lines += [
        f"- **When:** {when(drawn, timezone)}" + ("" if record.get("drawn_at") else " (when it was kept)"),
        f"- **Shown in chat:** {'yes' if record['shown'] else 'no'}",
        f"- **How it was made:** {_how(record)}",
    ]
    if record.get("given_title"):
        lines.append(f'- **Numbered on this page:** the title "{md(record["given_title"])}" was already used.')
    lines.append(f"- **Where it came from:** {_source(record)}")
    window = _window(record, timezone)
    if window:
        lines.append(f"- **Window:** {window}")
    lines += [f"- **sha256:** {code(record['sha256'])}", ""]
    lines += [f"**What it shows:** {md(record['shows']) if record.get('shows') else '_not described_'}", ""]
    lines += [f"**Conclusion:** {md(record['conclusion']) if record.get('conclusion') else '_none recorded_'}", ""]
    return lines


def render_page(incident_id: str, timezone: str = "UTC") -> str | None:
    """The charts page of an incident, or None when it has no charts or shared images."""
    found = entries(incident_id)
    if not found:
        return None
    shown = sum(1 for record in found if record["shown"])
    undescribed = sum(1 for record in found if not record.get("shows"))
    lines = [
        f"# Charts: {incident_id}",
        "",
        "Every chart drawn for this incident and every image shown in its chat, in the order they were made: how "
        "each was made, where it came from, what it shows and what was concluded from it. Written by "
        "`audit.py commit` from the records kept during the incident (homelabia#451). Private, like the audit "
        "log beside it.",
        "",
        f"{len(found)} image(s): {shown} shown in chat, {len(found) - shown} not shown; {undescribed} not described.",
        "",
    ]
    for number, record in enumerate(found, start=1):
        lines += _entry(number, record, incident_id, timezone)
    return "\n".join(lines).rstrip() + "\n"
