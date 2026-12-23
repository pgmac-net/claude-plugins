#!/usr/bin/env python3
"""Security scanning probes for the sre-harness security-scanning journeys (homelabia#296).

Runs on the prober host as an unprivileged service. A background loop reads
Dependency-Track (DT) and GitHub every refresh interval and keeps one result per
target; Alloy scrapes each target every minute from /probe?target=<name> as
job="sre-probe", target="security-<name>". A scrape only reads the cached result.

Targets (each SLI is the share of minutes in which nothing is overdue):

coverage     one series per scheduled-source project (source:server, source:image;
             active, latest version of each name). Success: its last BOM import is
             younger than the source's limit (server 48h; image 9 days: the image
             scanner re-uploads an unchanged digest after 7 days and runs daily, so a
             BOM can be a little over 8 days old before it is refreshed).
feed-nvd     the newest NVD vulnerability in DT was published within feed_hours. NVD
             publishes every day, weekends included.
feed-ghsa    no reviewed advisory GitHub lists has been missing from DT for more than
             feed_hours. GitHub publishes on weekdays, so an age rule fails every
             weekend, and comparing the two newest dates fails every Monday: the first
             advisory after the gap makes DT look days behind until its daily sync
             (homelabia#474). GitHub unreadable fails the target.
detection    every new unsuppressed CRITICAL/HIGH finding on the latest version of a
             public (or untagged) non-SaaS project, first seen by this probe more
             than detect_minutes ago, has a CVE checker issue (open or closed):
             either a per-advisory issue whose body ends in
             <!-- dt:<project>:<vulnId> -->, or a package issue (homelabia#575)
             whose body ends in <!-- dt-pkg:... --> and lists that fingerprint
             in its <!-- dt-advisories: ... --> line. "New" means a
             fingerprint the probe had not seen before (state_file); the first run
             records everything present as known. attributedOn is not enough: a
             BOM re-upload re-attributes old findings. A project whose findings
             cannot be read fails the target (fail closed).
triage       every open finding issue the triage runner would take (private repo,
             trusted author, label security, no skip or drill label) that is older
             than triage_hours has a comment by a triage author ending in
             <!-- sre-triage:<fingerprint> --> (per-advisory issue) or
             <!-- sre-triage:<package key>:<advisory hash> --> matching the issue's
             current advisory list (package issue). For a package issue the clock
             starts at the later of its creation and the last comment by a trusted
             author ending in <!-- dt-advisory-added -->.

If a target's last finished cycle is older than stale_after, it reports 0, so a
wedged loop reads as failing and never serves a stale 1. A target whose inputs
cannot be read reports a single 0. Which items failed goes to the journal (at
most max_logged per target per cycle), never into a label.

Credentials, all read from files (mode 600) and never logged:
  dt_key_file        DT API key of the read-only harness-read team
  github_app_id      the read-only sre-harness-reader GitHub App (Issues, Metadata: read)
  github_key_file    its private key; installation tokens are minted with openssl
  github_token_file  alternative to the App, for a one-off run from a laptop
"""

# Each probe is a standalone file deployed on its own (no shared module on the prober host),
# so the /metrics server and argument boilerplate repeat the other probes on purpose.
# pylint: disable=duplicate-code
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import re
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LOG = logging.getLogger("security-probe")

TARGETS = ("coverage", "feed-nvd", "feed-ghsa", "detection", "triage")
SERIOUS = ("CRITICAL", "HIGH")
PAGE_SIZE = 100
# Must match sbom-scanner issues/model.py and n8n-workflows dependencytrack-github.json.
FINDING_MARKER = re.compile(r"<!-- (dt:[A-Za-z0-9._:/@+-]+:[A-Za-z0-9._/@+-]+) -->")
TRIAGE_MARKER = re.compile(r"<!-- sre-triage:(dt(?:-pkg)?:[A-Za-z0-9._:/@+-]+) -->")
# A package issue (homelabia#575): one issue per project, package and version. Its last line is
# the package key; its advisory line sits above it, with at most an absent-since line between.
PACKAGE_MARKER = re.compile(r"<!-- (dt-pkg:[A-Za-z0-9._:/@+-]+) -->")
ADVISORIES_MARKER = re.compile(r"<!-- dt-advisories:((?: dt:[A-Za-z0-9._:/@+-]+:[A-Za-z0-9._/@+-]+)+) -->")
ABSENT_MARKER = re.compile(r"<!-- dt-absent-since:\d{4}-\d{2}-\d{2} -->")
ADDED_MARKER = "<!-- dt-advisory-added -->"
SEARCH_QUERY = """
query($q: String!, $after: String) {
  search(query: $q, type: ISSUE, first: 50, after: $after) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes { ... on Issue {
      number body createdAt state author { __typename login }
      repository { nameWithOwner isPrivate }
      labels(first: 50) { nodes { name } }
      comments(last: 100) { nodes { author { __typename login } body createdAt } }
    } }
  }
}
"""
# GitHub search never returns more than 1000 results for one query.
SEARCH_LIMIT = 1000


class ProbeError(Exception):
    """An input could not be read; the target fails closed."""


# pylint: disable=too-many-instance-attributes
@dataclass
class Config:
    """Probe settings; the defaults match the approved plan (homelabia#296)."""

    dt_url: str = ""
    dt_key_file: str = "~/.config/sre-harness/dtrack-key"
    github_api: str = "https://api.github.com"
    github_app_id: str = ""
    github_key_file: str = ""
    github_token_file: str = ""
    owner: str = ""
    trusted_authors: str = ""
    triage_authors: str = ""
    label: str = "security"
    skip_labels: str = "status:in-review"
    drill_label: str = "drill"
    coverage_server_hours: float = 48.0
    coverage_image_hours: float = 216.0
    feed_hours: float = 36.0
    detect_minutes: float = 60.0
    state_file: str = "~/.local/state/sre-probes/security-seen.json"
    triage_hours: float = 24.0
    listen: str = "127.0.0.1"
    port: int = 9472
    refresh: float = 600.0
    stale_after: float = 1500.0
    timeout: float = 60.0
    attempts: int = 3
    workers: int = 4
    max_logged: int = 10


@dataclass
class TargetResult:
    """One target's outcome: its series (labels, ok) and the reasons for each failure."""

    series: list[tuple[dict[str, str], bool]] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    duration: float = 0.0

    @classmethod
    def single(cls, ok: bool, failures: list[str] | None = None) -> TargetResult:
        """A target with one unlabelled series."""
        return cls([({}, ok)], failures or [])


def csv(text: str) -> set[str]:
    """A comma list as a set, blanks dropped."""
    return {part.strip() for part in text.split(",") if part.strip()}


def parse_time(text: str) -> float:
    """Epoch seconds of an ISO 8601 time ('Z' or offset)."""
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()  # noqa: FURB162 - the probes also run on Python 3.10


def read_secret(path: str) -> str:
    """The stripped content of a credential file; raises ProbeError if unreadable or empty."""
    try:
        value = Path(path).expanduser().read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ProbeError(f"cannot read credential file {path}: {exc.strerror}") from exc
    if not value:
        raise ProbeError(f"credential file {path} is empty")
    return value


# --- fingerprints, the same rules as sbom-scanner and the n8n filer -----------------


def safe_part(text: str) -> str:
    """A fingerprint part: only [A-Za-z0-9._:/@+-], no hyphen runs."""
    return re.sub(r"-{2,}", "-", re.sub(r"[^A-Za-z0-9._:/@+-]", "", text or ""))


def fingerprint(project: str, vuln_id: str) -> str:
    """``dt:<project>:<vulnId>``: one issue per vulnerability per project, any version."""
    return f"dt:{safe_part(project)}:{safe_part(vuln_id).replace(':', '')}"


def last_line(body: str) -> str:
    """The last non-blank line of a text, stripped."""
    lines = [line.strip() for line in (body or "").splitlines() if line.strip()]
    return lines[-1] if lines else ""


def finding_marker(body: str) -> str | None:
    """The fingerprint of an individual finding issue (its body's last line), or None."""
    match = FINDING_MARKER.fullmatch(last_line(body))
    return match.group(1) if match else None


@dataclass(frozen=True)
class FindingIssue:
    """What an issue files: one advisory (old format) or a package's advisories (homelabia#575).

    ``key`` is what its triage comment names: the fingerprint, or the package key followed by
    the advisory hash, so a triage of an older advisory list no longer counts.
    """

    key: str
    fingerprints: frozenset[str]
    package: bool = False


def advisory_hash(fingerprints) -> str:
    """12 hex characters of sha1 over the sorted fingerprints, space-separated.

    Must match sbom-scanner issues/render.py and security_triage.py.
    """
    text = " ".join(sorted(fingerprints))
    return hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest()[:12]


def finding_issue(body: str) -> FindingIssue | None:
    """Parse a finding issue's body; None if it is not one.

    Only the last line names the issue, and the advisory line must sit directly above it (an
    absent-since line may come between), so markers quoted in advisory text cannot count.
    """
    lines = [line.strip() for line in (body or "").splitlines() if line.strip()]
    if not lines:
        return None
    fp = finding_marker(lines[-1])
    if fp:
        return FindingIssue(fp, frozenset({fp}))
    package = PACKAGE_MARKER.fullmatch(lines[-1])
    if not package:
        return None
    above = lines[-3:-1][::-1]  # nearest first
    if above and ABSENT_MARKER.fullmatch(above[0]):
        above = above[1:]
    listed = ADVISORIES_MARKER.fullmatch(above[0]) if above else None
    if not listed:
        return None
    fps = frozenset(listed.group(1).split())
    return FindingIssue(f"{package.group(1)}:{advisory_hash(fps)}", fps, package=True)


def is_triage_comment(body: str, fp: str) -> bool:
    """Whether a comment is the triage of that finding: only a marker on its last line counts."""
    match = TRIAGE_MARKER.fullmatch(last_line(body))
    return bool(match) and match.group(1) == fp


def login(author: dict | None) -> str:
    """An author's login, with [bot] for apps (as security_triage.py does)."""
    author = author or {}
    name = str(author.get("login") or "")
    return f"{name}[bot]" if author.get("__typename") == "Bot" and not name.endswith("[bot]") else name


# --- projects ----------------------------------------------------------------------


def tags_of(project: dict) -> set[str]:
    """A DT project's tag names."""
    return {t.get("name", "") for t in project.get("tags") or []}


def tag_value(tags: set[str], prefix: str) -> str:
    """The first value of a ``prefix:value`` tag, or empty."""
    head = f"{prefix}:"
    return next(iter(sorted(t[len(head) :] for t in tags if t.startswith(head))), "")


def latest_projects(raw: list[dict]) -> list[dict]:
    """The latest version of each active project that has a BOM (as sbom-scanner chooses)."""
    best: dict[str, dict] = {}
    for p in raw:
        if p.get("active", True) is False or not p.get("lastBomImport"):
            continue
        cur = best.get(p["name"])
        rank = (bool(p.get("isLatest")), p.get("lastBomImport") or 0)
        if cur is None or rank > (
            bool(cur.get("isLatest")),
            cur.get("lastBomImport") or 0,
        ):
            best[p["name"]] = p
    return [best[name] for name in sorted(best)]


def is_public(project: dict) -> bool:
    """Public unless tagged exposure:internal (fail safe, decision 2 of homelabia#267)."""
    return "exposure:internal" not in tags_of(project)


# --- evaluators (pure: inputs in, result out) -----------------------------------------


def evaluate_coverage(projects: list[dict], config: Config, now: float) -> TargetResult:
    """One series per scheduled-source project: its BOM is younger than the source's limit."""
    limits = {
        "server": config.coverage_server_hours,
        "image": config.coverage_image_hours,
    }
    result = TargetResult()
    for p in latest_projects(projects):
        source = tag_value(tags_of(p), "source")
        if source not in limits:
            continue
        age_h = (now - p["lastBomImport"] / 1000) / 3600
        ok = age_h <= limits[source]
        result.series.append(({"project": p["name"]}, ok))
        if not ok:
            result.failures.append(f"{p['name']}: BOM {age_h:.0f}h old (max {limits[source]:.0f}h)")
    if not result.series:
        return TargetResult.single(False, ["no source:server or source:image projects in DT"])
    return result


def evaluate_missing(
    dt_newest: str | None, missing_since: str | None, name: str, config: Config, now: float
) -> TargetResult:
    """No advisory upstream lists has been missing from DT for more than feed_hours."""
    if not dt_newest:
        return TargetResult.single(False, [f"{name}: no advisories from this source in DT"])
    if missing_since:
        missing_h = (now - parse_time(missing_since)) / 3600
        if missing_h > config.feed_hours:
            return TargetResult.single(
                False,
                [
                    (
                        f"{name}: DT has been missing an advisory for {missing_h:.0f}h (newest in DT "
                        f"{dt_newest}, oldest missing {missing_since}; max {config.feed_hours:.0f}h)"
                    )
                ],
            )
    return TargetResult.single(True)


def evaluate_feed(newest_published: str | None, name: str, config: Config, now: float) -> TargetResult:
    """The newest vulnerability of a source was published within feed_hours."""
    if not newest_published:
        return TargetResult.single(False, [f"{name}: no vulnerabilities from this source"])
    age_h = (now - parse_time(newest_published)) / 3600
    if age_h > config.feed_hours:
        return TargetResult.single(
            False,
            [f"{name}: newest published {age_h:.0f}h ago (max {config.feed_hours:.0f}h)"],
        )
    return TargetResult.single(True)


def detection_scope(projects: list[dict]) -> list[dict]:
    """Projects whose serious findings must reach an issue: public or untagged, not SaaS."""
    return [p for p in latest_projects(projects) if is_public(p) and tag_value(tags_of(p), "source") != "saas"]


def serious_findings(project: dict, findings: list[dict]) -> dict[str, str]:
    """{fingerprint: severity} of a project's unsuppressed CRITICAL/HIGH findings, of any age.

    Old ones are recorded too, so a later re-attribution is recognised as known.
    """
    found: dict[str, str] = {}
    for f in findings:
        vuln = f.get("vulnerability") or {}
        severity = str(vuln.get("severity") or "").upper()
        if (f.get("analysis") or {}).get("isSuppressed") or severity not in SERIOUS:
            continue
        found.setdefault(fingerprint(project["name"], str(vuln.get("vulnId") or "")), severity)
    return found


def update_seen(seen: dict[str, float], current: dict[str, str], now: float, seeding: bool) -> dict[str, float]:
    """First sighting of each fingerprint.

    When seeding (no history yet) everything present counts as known (0), so only a
    fingerprint new to its project afterwards is a detection.

    attributedOn alone cannot say "new": a BOM re-upload (a new image digest, the nightly server
    BOM) re-attributes findings that were filed or summarised long ago, and the filer rightly
    does not file them again.
    """
    updated = dict(seen)
    for fp in current:
        updated.setdefault(fp, 0.0 if seeding else now)
    return updated


def overdue(current: dict[str, str], seen: dict[str, float], config: Config, now: float) -> dict[str, str]:
    """{fingerprint: description} of new serious findings first seen over detect_minutes ago."""
    cutoff = now - config.detect_minutes * 60
    return {
        fp: f"{fp} ({severity}, first seen {(now - seen[fp]) / 3600:.1f}h ago)"
        for fp, severity in current.items()
        if 0 < seen.get(fp, now) <= cutoff
    }


def evaluate_detection(due: dict[str, str], filed: set[str]) -> TargetResult:
    """Every overdue finding has an issue."""
    missing = sorted(fp for fp in due if fp not in filed)
    return TargetResult.single(not missing, [f"no issue: {due[fp]}" for fp in missing])


class SeenStore:
    """First-seen times of serious fingerprints, kept in a JSON file across restarts."""

    def __init__(self, path: str):
        self.path = Path(path).expanduser() if path else None

    def load(self) -> dict[str, float] | None:
        """The saved map, or None when there is no history yet (the next cycle seeds)."""
        if self.path is None or not self.path.exists():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ProbeError(f"cannot read {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ProbeError(f"{self.path} is not a JSON object")
        return {str(k): float(v) for k, v in data.items()}

    def save(self, seen: dict[str, float]) -> None:
        """Write the map atomically."""
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(seen, sort_keys=True), encoding="utf-8")
        tmp.replace(self.path)


def filed_fingerprints(nodes: list[dict], config: Config) -> set[str]:
    """Fingerprints of finding issues (any state) by a trusted author in the owner's repos."""
    trusted = csv(config.trusted_authors)
    found = set()
    for node in nodes:
        repo = str((node.get("repository") or {}).get("nameWithOwner") or "")
        if repo.partition("/")[0].lower() != config.owner.lower() or login(node.get("author")) not in trusted:
            continue
        parsed = finding_issue(str(node.get("body") or ""))
        if parsed:
            found |= parsed.fingerprints
    return found


def evaluate_triage(  # pylint: disable=too-many-locals
    nodes: list[dict], config: Config, now: float
) -> TargetResult:
    """Every issue the triage runner would take, older than triage_hours, has its triage comment."""
    trusted, triagers = csv(config.trusted_authors), csv(config.triage_authors)
    skip = csv(config.skip_labels) | {config.drill_label}
    cutoff = now - config.triage_hours * 3600
    missing = []
    for node in nodes:
        repository = node.get("repository") or {}
        repo = str(repository.get("nameWithOwner") or "")
        labels = {label["name"] for label in (node.get("labels") or {}).get("nodes") or []}
        parsed = finding_issue(str(node.get("body") or ""))
        comments = (node.get("comments") or {}).get("nodes") or []
        started = parse_time(str(node.get("createdAt")))
        if parsed and parsed.package:
            started = max(
                [started]
                + [
                    parse_time(str(c.get("createdAt")))
                    for c in comments
                    if login(c.get("author")) in trusted
                    and last_line(str(c.get("body") or "")) == ADDED_MARKER
                    and c.get("createdAt")
                ]
            )
        wanted = (
            parsed is not None,
            str(node.get("state") or "OPEN").upper() == "OPEN",
            bool(repository.get("isPrivate")),
            repo.partition("/")[0].lower() == config.owner.lower(),
            login(node.get("author")) in trusted,
            config.label in labels,
            not labels & skip,
            started <= cutoff,
        )
        if not all(wanted):
            continue
        key = parsed.key if parsed else ""
        if not any(
            login(c.get("author")) in triagers and is_triage_comment(str(c.get("body") or ""), key) for c in comments
        ):
            age_h = (now - started) / 3600
            missing.append(f"untriaged: {repo}#{node.get('number')} ({age_h:.0f}h old)")
    return TargetResult.single(not missing, missing)


# --- clients ---------------------------------------------------------------------------


def _request(
    url: str,
    headers: dict[str, str],
    *,
    data: bytes | None = None,
    timeout: float = 60.0,
):
    """(body as JSON, headers) of one HTTP request; raises ProbeError on any failure."""
    req = urllib.request.Request(  # noqa: S310 - https, site configuration
        url, data=data, headers=headers, method="POST" if data is not None else "GET"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - https, site configuration
            return json.loads(resp.read().decode("utf-8") or "null"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        raise ProbeError(f"{urllib.parse.urlsplit(url).path}: HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise ProbeError(f"{urllib.parse.urlsplit(url).path}: {exc}") from exc


class Dtrack:
    """Read-only Dependency-Track client."""

    def __init__(self, config: Config, sleep=time.sleep):
        self.config = config
        self.sleep = sleep

    def _get(self, path: str, params: dict[str, str | int]):
        url = f"{self.config.dt_url.rstrip('/')}{path}?{urllib.parse.urlencode(params)}"
        headers = {
            "X-Api-Key": read_secret(self.config.dt_key_file),
            "Accept": "application/json",
        }
        for attempt in range(self.config.attempts):
            try:
                return _request(url, headers, timeout=self.config.timeout)
            except ProbeError:
                if attempt + 1 >= self.config.attempts:
                    raise
                self.sleep(5 * (attempt + 1))
        raise ProbeError("unreachable")  # pragma: no cover

    def _paged(self, path: str, params: dict[str, str | int]) -> list[dict]:
        items: list[dict] = []
        page = 1
        while True:
            body, headers = self._get(path, {**params, "pageSize": PAGE_SIZE, "pageNumber": page})
            if not isinstance(body, list):
                raise ProbeError(f"{path} did not return a list")
            items += body
            total = int(headers.get("X-Total-Count") or headers.get("x-total-count") or len(items))
            if not body or len(items) >= total:
                return items
            page += 1

    def projects(self) -> list[dict]:
        """Every active project (with tags)."""
        return self._paged("/api/v1/project", {"excludeInactive": "true"})

    def findings(self, project_uuid: str) -> list[dict]:
        """The unsuppressed findings of one project version."""
        return self._paged(f"/api/v1/finding/project/{project_uuid}", {"suppressed": "false"})

    def newest_published(self, source: str, search: str = "") -> str | None:
        """Publication time of the newest vulnerability from a source (NVD, GITHUB)."""
        params: dict[str, str | int] = {
            "pageSize": 50,
            "pageNumber": 1,
            "sortName": "published",
            "sortOrder": "desc",
        }
        if search:
            params["searchText"] = search
        body, _ = self._get("/api/v1/vulnerability", params)
        for vuln in body if isinstance(body, list) else []:
            if vuln.get("source") == source and vuln.get("published"):
                return str(vuln["published"])
        return None


def b64url(data: bytes) -> str:
    """Unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def app_jwt(app_id: str, key_file: str, now: float) -> str:
    """A 9-minute GitHub App JWT, signed RS256 by openssl (the standard library has no RSA)."""
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    claims = b64url(json.dumps({"iat": int(now) - 60, "exp": int(now) + 540, "iss": app_id}).encode())
    signing_input = f"{header}.{claims}".encode()
    key = str(Path(key_file).expanduser())
    try:
        signed = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", key],
            input=signing_input,
            capture_output=True,
            check=True,
            timeout=30,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProbeError(f"cannot sign the GitHub App JWT with {key_file}") from exc
    return f"{header}.{claims}.{b64url(signed)}"


class GitHub:
    """Read-only GitHub client: App installation tokens, or a token file."""

    def __init__(self, config: Config, clock=time.time):
        self.config = config
        self.clock = clock
        self._token = ""
        self._expires = 0.0

    def token(self) -> str:
        """A token valid for at least 10 more minutes."""
        if self.config.github_token_file:
            return read_secret(self.config.github_token_file)
        if not (self.config.github_app_id and self.config.github_key_file):
            raise ProbeError("no GitHub credentials: set github_app_id and github_key_file")
        now = self.clock()
        if self._token and self._expires - now > 600:
            return self._token
        jwt = app_jwt(self.config.github_app_id, self.config.github_key_file, now)
        headers = {
            "Authorization": f"Bearer {jwt}",
            "Accept": "application/vnd.github+json",
        }
        api = self.config.github_api.rstrip("/")
        installation, _ = _request(
            f"{api}/orgs/{self.config.owner}/installation",
            headers,
            timeout=self.config.timeout,
        )
        body, _ = _request(
            f"{api}/app/installations/{installation['id']}/access_tokens",
            headers,
            data=b"{}",
            timeout=self.config.timeout,
        )
        self._token = str(body["token"])
        self._expires = parse_time(str(body["expires_at"]))
        return self._token

    def newest_advisory(self) -> str | None:
        """Publication time of the newest reviewed advisory GitHub lists (public data)."""
        api = self.config.github_api.rstrip("/")
        headers = {
            "Authorization": f"Bearer {self.token()}",
            "Accept": "application/vnd.github+json",
        }
        body, _ = _request(
            f"{api}/advisories?type=reviewed&sort=published&direction=desc&per_page=1",
            headers,
            timeout=self.config.timeout,
        )
        if not isinstance(body, list) or not body:
            raise ProbeError("GitHub listed no advisories")
        published = body[0].get("published_at")
        if not published:
            raise ProbeError("GitHub's newest advisory has no published_at")
        return str(published)

    def missing_since(self, dt_newest: str | None) -> str | None:
        """When GitHub listed the oldest reviewed advisory newer than DT's newest, or None."""
        newest = self.newest_advisory()
        if not dt_newest or parse_time(newest) <= parse_time(dt_newest):
            return None
        query = urllib.parse.urlencode(
            {
                "type": "reviewed",
                "sort": "published",
                "direction": "asc",
                "per_page": 100,
                "published": f">={dt_newest}",
            }
        )
        headers = {"Authorization": f"Bearer {self.token()}", "Accept": "application/vnd.github+json"}
        body, _ = _request(
            f"{self.config.github_api.rstrip('/')}/advisories?{query}", headers, timeout=self.config.timeout
        )
        if not isinstance(body, list) or not body or not all(a.get("published_at") for a in body):
            raise ProbeError("GitHub's advisory list is unusable")
        # A late review lists an advisory under its old publication date: DT could not have had it before.
        listed = [
            max(str(a["published_at"]), str(a.get("github_reviewed_at") or ""))
            for a in body
            if not a.get("withdrawn_at") and parse_time(a["published_at"]) > parse_time(dt_newest)
        ]
        return min(listed, default=None)

    def search(self, query: str) -> list[dict]:
        """Every issue matching a search (GraphQL), refusing a result set GitHub would truncate."""
        nodes: list[dict] = []
        after = None
        while True:
            payload = json.dumps({"query": SEARCH_QUERY, "variables": {"q": query, "after": after}}).encode()
            headers = {
                "Authorization": f"Bearer {self.token()}",
                "Content-Type": "application/json",
            }
            body, _ = _request(
                f"{self.config.github_api.rstrip('/')}/graphql",
                headers,
                data=payload,
                timeout=self.config.timeout,
            )
            if not isinstance(body, dict) or body.get("errors") or not body.get("data"):
                raise ProbeError("GitHub search refused")
            found = body["data"]["search"]
            if int(found.get("issueCount") or 0) >= SEARCH_LIMIT:
                raise ProbeError(f"search matches {found['issueCount']} issues; GitHub returns at most {SEARCH_LIMIT}")
            nodes += [n for n in found["nodes"] if n]
            if not found["pageInfo"].get("hasNextPage"):
                return nodes
            after = found["pageInfo"]["endCursor"]


# --- the probe ---------------------------------------------------------------------------


class SecurityProbe:
    """Runs the evaluators every refresh and keeps each target's last result for /probe."""

    def __init__(  # pylint: disable=too-many-arguments
        self,
        config: Config,
        dt: Dtrack,
        github: GitHub,
        *,
        seen: SeenStore | None = None,
        clock=time.time,
    ):
        self.config = config
        self.dt = dt
        self.github = github
        self.seen = seen or SeenStore(config.state_file)
        self.clock = clock
        self._lock = threading.Lock()
        self._results: dict[str, tuple[TargetResult, float]] = {}

    def _timed(self, fn) -> TargetResult:
        start = time.monotonic()
        try:
            result = fn()
        except ProbeError as exc:
            result = TargetResult.single(False, [f"input unreadable: {exc}"])
        result.duration = time.monotonic() - start
        return result

    def _detection(self, projects: list[dict], now: float) -> TargetResult:
        scope = detection_scope(projects)

        def one(project: dict) -> tuple[dict, list[dict] | None]:
            try:
                return project, self.dt.findings(project["uuid"])
            except ProbeError:
                return project, None

        with ThreadPoolExecutor(self.config.workers) as pool:
            fetched = list(pool.map(one, scope))
        unreadable = sorted(p["name"] for p, fs in fetched if fs is None)
        if unreadable:
            raise ProbeError(f"findings unreadable for {', '.join(unreadable)}")
        current: dict[str, str] = {}
        for project, findings in fetched:
            current.update(serious_findings(project, findings or []))
        saved = self.seen.load()
        if saved is None:
            LOG.info(
                "detection: no history, %d serious findings recorded as known",
                len(current),
            )
        seen = update_seen(saved or {}, current, now, seeding=saved is None)
        self.seen.save(seen)
        due = overdue(current, seen, self.config, now)
        if not due:
            return TargetResult.single(True)
        query = self._query("")
        return evaluate_detection(due, filed_fingerprints(self.github.search(query), self.config))

    def _query(self, state: str) -> str:
        """The finding-issue search (summary issues are left out by title)."""
        return f'org:{self.config.owner} is:issue {state}label:"{self.config.label}" NOT "CVE backlog" in:title'

    def _ghsa(self, now: float) -> TargetResult:
        newest = self.dt.newest_published("GITHUB", "GHSA-")
        return evaluate_missing(newest, self.github.missing_since(newest), "ghsa", self.config, now)

    def _triage(self, now: float) -> TargetResult:
        query = self._query("is:open ")
        return evaluate_triage(self.github.search(query), self.config, now)

    def run_cycle(self) -> dict[str, TargetResult]:
        """Evaluate every target; one unreadable input fails only the targets that need it."""
        now = self.clock()
        projects: list[dict] | None = None
        project_error = ""
        try:
            projects = self.dt.projects()
        except ProbeError as exc:
            project_error = str(exc)

        def with_projects(fn):
            def run():
                if projects is None:
                    raise ProbeError(f"projects: {project_error}")
                return fn(projects)

            return run

        return {
            "coverage": self._timed(with_projects(lambda ps: evaluate_coverage(ps, self.config, now))),
            "feed-nvd": self._timed(
                lambda: evaluate_feed(self.dt.newest_published("NVD", "CVE-"), "nvd", self.config, now)
            ),
            "feed-ghsa": self._timed(lambda: self._ghsa(now)),
            "detection": self._timed(with_projects(lambda ps: self._detection(ps, now))),
            "triage": self._timed(lambda: self._triage(now)),
        }

    def record(self, results: dict[str, TargetResult]) -> None:
        """Store a finished cycle and log each failed target's reasons."""
        finished = time.monotonic()
        with self._lock:
            for name, result in results.items():
                self._results[name] = (result, finished)
        for name, result in results.items():
            if result.failures:
                shown = result.failures[: self.config.max_logged]
                more = len(result.failures) - len(shown)
                LOG.error(
                    "%s failed: %s%s",
                    name,
                    "; ".join(shown),
                    f" (and {more} more)" if more > 0 else "",
                )

    def render(self, target: str) -> str | None:
        """Prometheus text for one target, or None before its first cycle."""
        with self._lock:
            entry = self._results.get(target)
        if entry is None:
            return None
        result, finished = entry
        fresh = (time.monotonic() - finished) <= self.config.stale_after
        lines = [
            (f"# HELP probe_success Whether the security {target} check passed (0 if the result is stale)."),
            "# TYPE probe_success gauge",
        ]
        for labels, ok in result.series:
            text = ",".join(f'{k}="{_escape(v)}"' for k, v in sorted(labels.items()))
            lines.append(
                f"probe_success{{{text}}} {1 if ok and fresh else 0}"
                if text
                else f"probe_success {1 if ok and fresh else 0}"
            )
        lines += [
            "# HELP probe_duration_seconds Duration of the last evaluation of this target.",
            "# TYPE probe_duration_seconds gauge",
            f"probe_duration_seconds {result.duration:.3f}",
        ]
        return "\n".join(lines) + "\n"

    def loop(self, stop: threading.Event) -> None:
        """Run a cycle every refresh until stop is set."""
        while not stop.is_set():
            start = time.monotonic()
            self.record(self.run_cycle())
            stop.wait(max(0.0, self.config.refresh - (time.monotonic() - start)))


def _escape(value: str) -> str:
    """A Prometheus label value, escaped."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def make_handler(probe: SecurityProbe):
    """Build the /probe?target=<name> request handler for probe."""

    class Handler(BaseHTTPRequestHandler):
        """Serves /probe only."""

        def do_GET(self):  # pylint: disable=invalid-name
            """Answer GET /probe?target=<name>; 503 before that target's first cycle."""
            url = urllib.parse.urlsplit(self.path)
            target = urllib.parse.parse_qs(url.query).get("target", [""])[0]
            if url.path != "/probe" or target not in TARGETS:
                self.send_response(404)
                self.end_headers()
                return
            body = probe.render(target)
            if body is None:
                self.send_response(503)
                self.end_headers()
                return
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            """Silence per-request logging."""

    return Handler


def parse_args(argv=None) -> tuple[Config, bool]:
    """Build a Config from the command line, and whether to run one cycle only."""
    defaults = Config()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--once", action="store_true", help="run one cycle, print every target, exit")
    for name, value in vars(defaults).items():
        parser.add_argument(f"--{name.replace('_', '-')}", type=type(value), default=value)
    args = vars(parser.parse_args(argv))
    once = bool(args.pop("once"))
    missing = [f"--{name.replace('_', '-')}" for name in ("dt_url", "owner") if not args[name]]
    if missing:
        parser.error(f"site settings are required: {', '.join(missing)}")
    return Config(**args), once


def main(argv=None) -> int:
    """Start the probe loop and the /probe server (localhost unless --listen says otherwise)."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    config, once = parse_args(argv)
    probe = SecurityProbe(config, Dtrack(config), GitHub(config))
    if once:
        probe.record(probe.run_cycle())
        for target in TARGETS:
            print(f"# target={target}\n{probe.render(target)}")
        return 0
    stop = threading.Event()
    server = ThreadingHTTPServer((config.listen, config.port), make_handler(probe))

    def on_signal(_signum, _frame):
        # server.shutdown() blocks until serve_forever returns, so it cannot run
        # on the thread that is inside serve_forever (this handler's thread).
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    threading.Thread(target=probe.loop, args=(stop,), daemon=True).start()
    LOG.info("serving /probe on %s:%d", config.listen, config.port)
    try:
        server.serve_forever()
    finally:
        stop.set()
        LOG.info("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
