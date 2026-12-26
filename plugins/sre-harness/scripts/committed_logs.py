"""The audit logs of one incident that are already in the audit repository (ADR 0045).

An incident may be worked from more than one machine, and each keeps its own log. The first one committed
is '<incident>.jsonl'; a later one is '<incident>.<log id>.jsonl'. A log's id comes from its first record,
so it needs no bookkeeping: it survives a reopen, and logs from before ids existed have one too.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess  # noqa: S404 - fixed argv, no shell
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import audit_hook
import sre_common
from sre_common import SiteError

GIT_TIMEOUT = 30


@dataclass(frozen=True)
class CommittedLog:
    """One log file at a ref of the audit repository."""

    path: Path
    data: bytes

    @property
    def lines(self) -> list[bytes]:
        return [line for line in self.data.splitlines() if line.strip()]

    @property
    def log_id(self) -> str | None:
        return id_of(self.data)

    def holds(self, records: int, head: str) -> bool:
        """Whether this log's record number 'records' is the one with that hash."""
        return 0 < records <= len(self.lines) and hashlib.sha256(self.lines[records - 1]).hexdigest() == head


def id_of(data: bytes) -> str | None:
    """The log id of a log's bytes, or None when it is empty."""
    first = next((line for line in data.splitlines() if line.strip()), None)
    return audit_hook.id_of_line(first) if first is not None else None


def _git(checkout: Path, *args: str) -> bytes | None:
    git = shutil.which("git")
    if not git:
        return None
    try:
        done = subprocess.run(  # noqa: S603
            [git, "-C", str(checkout), *args], capture_output=True, check=False, timeout=GIT_TIMEOUT
        )
    except subprocess.TimeoutExpired:
        return None
    return done.stdout if done.returncode == 0 else None


def default_branch(checkout: Path) -> str:
    """The audit repository's default branch as this checkout knows it, such as origin/main."""
    found = _git(checkout, "rev-parse", "--abbrev-ref", "origin/HEAD")
    return found.decode().strip() if found else "origin/main"


def stem(target: Path) -> str:
    """What a log's file, images folder and charts page have in common: the incident id, or that and the log id."""
    return target.name.removesuffix(".jsonl")


def at_ref(checkout: Path, ref: str, directory: Path, incident_id: str) -> list[CommittedLog]:
    """Every log of the incident in a directory at a ref, the plain name first. Empty when there is none."""
    # A ref and a directory from site.yaml and git itself; '--' keeps either from being read as an option.
    listed = _git(checkout, "ls-tree", "--name-only", "-z", ref, "--", f"{directory}/")
    if listed is None:
        return []
    name = re.compile(rf"{re.escape(incident_id)}(?:\.[0-9a-f]{{{audit_hook.LOG_ID_LENGTH}}})?\.jsonl")
    paths = [Path(item) for item in listed.decode("utf-8", "replace").split("\0") if item]
    found = []
    for path in sorted((p for p in paths if name.fullmatch(p.name)), key=lambda p: (len(p.name), p.name)):
        data = _git(checkout, "show", f"{ref}:{path}")
        if data is not None:
            found.append(CommittedLog(path, data))
    return found


def find(logs: Iterable[CommittedLog], records: int, head: str) -> CommittedLog | None:
    """The log a pin was taken from, told by its record count and head hash."""
    return next((log for log in logs if log.holds(records, head)), None)


def by_id(logs: Iterable[CommittedLog], log_id: str | None) -> CommittedLog | None:
    return next((log for log in logs if log.log_id == log_id), None)


@dataclass(frozen=True)
class Place:
    """Where a log is committed: its file, and the branch its pull request comes from."""

    target: Path
    branch: str

    @property
    def stem(self) -> str:
        return stem(self.target)


def place(checkout: Path, remote_head: str, directory: Path, incident_id: str, pinned: bool | None) -> Place:
    """The file and branch for this machine's log.

    The first log committed for an incident has the plain name. A later one, from another machine, carries
    its log id, so it never touches the first, merged or still waiting for its pull request (ADR 0045).
    'pinned' is whether the timeline has pinned this log; None when the pins were not read (--offline), and
    then a second log is refused, because nothing tells it from a leftover.
    """
    spool = audit_hook.spool_path(incident_id).read_bytes()
    mine = id_of(spool)
    plain = Place(directory / f"{incident_id}.jsonl", f"audit/{incident_id}")
    named = Place(directory / f"{incident_id}.{mine}.jsonl", f"audit/{incident_id}.{mine}")
    merged = at_ref(checkout, remote_head, directory, incident_id)
    waiting = _git(checkout, "show", f"origin/{plain.branch}:{plain.target}")
    first = next((log for log in merged if log.path == plain.target), None)
    if first is None and waiting is not None:
        first = CommittedLog(plain.target, waiting)
    already = by_id(merged, mine)
    if already is not None:
        return plain if already.path == plain.target else named
    if first is None or first.log_id == mine:
        return plain
    if _git(checkout, "show", f"origin/{named.branch}:{named.target}") is not None:
        return named  # committed already, and waiting for its pull request
    # A machine that has committed or cleared its log records nothing more, so another log there is a leftover.
    leftover = audit_hook.is_closed(incident_id) or not (pinned or _overlaps(spool, first.data))
    if pinned is None or leftover:
        # Not another machine's log but one started here after the commit (homelabia#281).
        raise SiteError(
            f"{incident_id}: {plain.target} is already committed with {len(first.lines)} records that this spool "
            f"({len(spool.splitlines())} records) does not start with; not overwriting an audit record. "
            + ("Another machine's log is committed without --offline. " if pinned is None else "")
            + "A person can drop a spool started after the log was committed with "
            f"incident.py gc --incident {incident_id} --discard-spool"
        )
    return named


def _overlaps(spool: bytes, first: bytes) -> bool:
    """Whether the spool began before the first log ended: two machines at work at once, not a later re-spool."""
    try:
        began = json.loads(spool.splitlines()[0])["ts"]
        ended = json.loads(first.splitlines()[-1])["ts"]
        return sre_common.parse_utc(began) <= sre_common.parse_utc(ended)
    except (IndexError, KeyError, TypeError, ValueError):
        return False
