"""Every incident record a status shows, read from the code host (homelabia#397).

A record is an issue with one of the harness's labels and the body of a tracking
issue: the marker incident.py writes, or a '**Phase:**' line for one written by
hand. Both are needed. The site's incident label also marks action items, and the
tracker may be public, where anyone can write a body but only a maintainer can
set a label.

The phase of a closed record is not trusted: many are closed at an earlier one.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import incident
import sre_common

CLOSED_DAYS = 7
LIST_LIMIT = 200
TITLE_LIMIT = 100
FIELDS = "number,title,url,state,body,labels,createdAt,closedAt"
UTC_TIME = re.compile(r"\((\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\)")
LOCAL_TIME = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d)\b")
SEVERITY = re.compile(r"^P[1-4]\b")
PHASE_LIMIT = 40


@dataclass(frozen=True)
class Record:  # pylint: disable=too-many-instance-attributes
    """One incident. 'state' is active, awaiting (resolved, its issue still open) or closed."""

    id: str
    kind: str  # incident, triage, security or drill
    state: str
    title: str
    url: str
    phase: str
    severity: str | None
    started: datetime
    resolved: datetime | None = None
    dismissed: bool = False

    def run_seconds(self, now: datetime) -> int | None:
        """How long it has run, or ran; None when a resolved one did not record when."""
        end = now if self.state == "active" else self.resolved
        return None if end is None else int((end - self.started).total_seconds())


@dataclass
class Summary:
    records: list[Record] = field(default_factory=list)
    # A list reached LIST_LIMIT, so there may be more.
    truncated: bool = False


def _kind(labels: set[str], doc: dict[str, Any]) -> str | None:
    drill = (doc["incident"].get("drill") or {}).get("label")
    if drill and drill in labels:
        return "drill"
    if incident.SECURITY_LABEL in labels:
        return "security"
    if incident.AUTO_LABEL in labels:
        return "triage"
    return "incident" if doc["tracker"]["incident_label"] in labels else None


def _time(value: str | None, timezone: str) -> datetime | None:
    """The time in '20:08 AEST (2026-11-19T10:08:12Z)', or in a hand-written '2026-10-09 20:29 …'."""
    try:
        if exact := UTC_TIME.search(value or ""):
            return sre_common.parse_utc(exact.group(1))
        if local := LOCAL_TIME.match(value or ""):
            return datetime.fromisoformat(local.group(1)).replace(tzinfo=ZoneInfo(timezone))
    except ValueError:
        pass
    return None


def _title(text: str) -> str:
    line = " ".join(text.split())
    return line if len(line) <= TITLE_LIMIT else line[: TITLE_LIMIT - 1] + "…"


def parse(issue: dict[str, Any], alias: str, doc: dict[str, Any], now: datetime) -> Record | None:
    """One issue as a record, or None when it is not an incident's."""
    body = issue.get("body") or ""
    labels = {label["name"] for label in issue.get("labels") or []}
    kind, phase = _kind(labels, doc), incident.read_field(body, "Phase")
    if kind is None or (phase is None and incident.MARKER not in body):
        return None
    timezone = doc["incident"]["timezone"]
    created = sre_common.parse_utc(issue["createdAt"])
    started = _time(incident.read_field(body, "Detected"), timezone)
    if started is None or started > now:
        started = created
    resolved = _time(incident.read_field(body, "Resolved"), timezone)
    if resolved is not None and not started <= resolved <= now:
        resolved = None
    severity = SEVERITY.match(incident.read_field(body, "Severity") or "")
    if issue["state"] == "CLOSED":
        state = "closed"
    else:
        state = "awaiting" if (phase or "").startswith("Resolved") else "active"
    return Record(
        id=f"{alias}-{issue['number']}",
        kind=kind,
        state=state,
        title=_title(str(issue.get("title", ""))),
        url=str(issue.get("url", "")),
        phase=" ".join((phase or "").split())[:PHASE_LIMIT] or "no phase",
        severity=severity.group(0) if severity else None,
        started=started,
        resolved=resolved,
        dismissed=incident.DISMISSED_LABEL in labels,
    )


def aliases(doc: dict[str, Any]) -> list[str]:
    """The repositories incident records are kept in, each once."""
    found = [
        doc["tracker"]["repo"],
        (doc.get("runner") or {}).get("tracker_repo"),
        (doc["incident"].get("drill") or {}).get("repo"),
    ]
    return [alias for alias in dict.fromkeys(found) if alias]


def fetch(doc: dict[str, Any], now: datetime, timeout: float | None = None) -> Summary:
    """Every open record, and those closed in the last CLOSED_DAYS. Raises SiteError if any list cannot be read."""
    since = now - timedelta(days=CLOSED_DAYS)

    def listed(query: tuple[str, str]) -> list[dict[str, Any]]:
        alias, state = query
        args = ["issue", "list", "--repo", doc["repos"][alias]["repo"], "--state", state]
        args += ["--limit", str(LIST_LIMIT), "--json", FIELDS]
        if state == "closed":
            args += ["--search", f"closed:>={since.date().isoformat()}"]
        return json.loads(sre_common.run_gh(args, timeout=timeout) or "[]")

    queries = [(alias, state) for alias in aliases(doc) for state in ("open", "closed")]
    with ThreadPoolExecutor(max_workers=len(queries)) as pool:
        lists = list(pool.map(listed, queries))
    summary = Summary(truncated=any(len(items) >= LIST_LIMIT for items in lists))
    for (alias, state), items in zip(queries, lists, strict=True):
        for item in items:
            if state == "closed" and sre_common.parse_utc(item["closedAt"]) < since:
                continue
            record = parse(item, alias, doc, now)
            if record is not None:
                summary.records.append(record)
    summary.records.sort(key=lambda record: record.started)
    return summary
