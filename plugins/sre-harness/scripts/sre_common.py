"""Shared helpers for the sre-harness scripts: finding the site, loading files, schema checks."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess  # noqa: S404 - fixed argv, no shell
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import yaml
from jsonschema import Draft202012Validator

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"
SITE_ENV = "SRE_HARNESS_SITE"
SITE_FILE = "site.yaml"


class SiteError(Exception):
    """The site repository could not be found or read."""


@dataclass
class Report:
    """Outcome of validating one site."""

    site_root: Path
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        """True when no errors were found."""
        return not self.errors

    def as_dict(self) -> dict[str, Any]:
        """Serialisable form for --json output."""
        return {
            "site_root": str(self.site_root),
            "ok": self.ok,
            "errors": self.errors,
            "warnings": self.warnings,
            "summary": self.summary,
        }


def _pointer_file(env: dict[str, str], home: Path) -> Path:
    config_home = env.get("XDG_CONFIG_HOME") or str(home / ".config")
    return Path(config_home) / "sre-harness" / "site"


def resolve_site(
    explicit: str | None = None,
    env: dict[str, str] | None = None,
    home: Path | None = None,
) -> Path:
    """Find the site repository.

    Order: explicit path, the SRE_HARNESS_SITE environment variable, then
    ~/.config/sre-harness/site (a directory, a symlink to one, or a file whose
    first line is the path). Never guesses beyond that.
    """
    env = dict(os.environ) if env is None else env
    home = Path.home() if home is None else home

    if explicit and env.get(NO_CURRENT_ENV):
        # Under the chat gateway an allow-listed script runs without approval; another site.yaml could name
        # any variable as a token and any host to send it to. Only the gateway's own site may be named.
        own = resolve_site(None, env, home)
        named = Path(explicit).expanduser().resolve()
        if named != own:
            raise SiteError("this session is driven from chat; --site may only name the gateway's own site")
        return own

    candidate: Path | None = None
    source = ""
    if explicit:
        candidate, source = Path(explicit), "--site"
    elif env.get(SITE_ENV):
        candidate, source = Path(env[SITE_ENV]), SITE_ENV
    else:
        pointer = _pointer_file(env, home)
        if pointer.is_dir():
            candidate, source = pointer, str(pointer)
        elif pointer.is_file():
            lines = pointer.read_text(encoding="utf-8").strip().splitlines()
            first = lines[0].strip() if lines else ""
            if not first:
                raise SiteError(f"{pointer} is empty; it must contain the path to the site repository")
            candidate, source = Path(first), str(pointer)

    if candidate is None:
        raise SiteError(
            f"no site configured: set {SITE_ENV} to the site repository path, or create {_pointer_file(env, home)}"
        )

    root = candidate.expanduser()
    if not root.is_dir():
        raise SiteError(f"site path from {source} is not a directory: {root}")
    if not (root / SITE_FILE).is_file():
        raise SiteError(f"no {SITE_FILE} in site path from {source}: {root}")
    return root.resolve()


def load_yaml(path: Path) -> Any:
    """Parse one YAML file."""
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise SiteError(f"{path}: not valid YAML: {exc}") from exc


# Validators whose jsonschema message names keys only, never values.
_KEY_ONLY_VALIDATORS = {"additionalProperties", "required"}
_SAFE_TEMPLATES = {
    "const": "must be {limit!r}",
    "enum": "must be one of {limit}",
    "pattern": "does not match the pattern {limit}",
    "type": "must be of type {limit}",
    "format": "is not a valid {limit}",
    "maxProperties": "must have at most {limit} properties",
    "minItems": "must have at least {limit} item(s)",
    "minLength": "must be at least {limit} character(s) long",
    "minimum": "must be at least {limit}",
    "uniqueItems": "must not contain duplicates",
}


def _safe_message(err: Any) -> str:
    """Describe a schema violation without echoing the offending value.

    jsonschema's own messages quote the instance, which would print a secret
    that was put in the wrong field.
    """
    if err.validator in _KEY_ONLY_VALIDATORS:
        return err.message
    template = _SAFE_TEMPLATES.get(err.validator)
    if template is None:
        return f"failed the '{err.validator}' check"
    return template.format(limit=err.validator_value)


def schema_errors(doc: Any, schema_name: str) -> list[str]:
    """Return human-readable schema violations for a document. Values are never echoed."""
    schema = json.loads((SCHEMA_DIR / schema_name).read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
    found = []
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(part) for part in err.absolute_path) or "(root)"
        found.append(f"{where}: {_safe_message(err)}")
    return found


def print_findings(summary: dict[str, Any], warnings: list[str], errors: list[str]) -> None:
    """Print a report body in the order every script uses: summary, warnings, errors."""
    for key, value in summary.items():
        print(f"  {key}: {value}")
    for warning in warnings:
        print(f"WARNING {warning}")
    for error in errors:
        print(f"ERROR {error}")


# --- incidents ---------------------------------------------------------------

SEVERITIES = ("P1", "P2", "P3", "P4")
INCIDENT_ID = re.compile(r"^([a-z][a-z0-9_-]*)-(\d+)$")


def state_dir(env: dict[str, str] | None = None, home: Path | None = None) -> Path:
    """Per-user directory for incident state that must not live in a repository."""
    env = dict(os.environ) if env is None else env
    home = Path.home() if home is None else home
    base = env.get("XDG_STATE_HOME") or str(home / ".local" / "state")
    return Path(base) / "sre-harness"


def load_site(explicit: str | None = None) -> tuple[Path, dict[str, Any]]:
    """Resolve the site and return its root and a schema-valid site document."""
    site_root = resolve_site(explicit)
    doc = load_yaml(site_root / SITE_FILE)
    problems = schema_errors(doc, "site.schema.json")
    if problems:
        raise SiteError(f"site.yaml is not valid ({len(problems)} problem(s)); run validate_site.py first")
    return site_root, doc


def credential_names(doc: dict[str, Any]) -> list[str]:
    """Every environment variable the site says holds a credential, whatever its name."""
    names = {name for source in doc.get("monitoring", []) for name in source.get("credentials_env", [])}
    assist = (doc.get("incident") or {}).get("assist") or {}
    runner, slo = doc.get("runner") or {}, doc.get("slo") or {}
    names |= {assist.get("api_key_env"), runner.get("user_env"), runner.get("password_env"), slo.get("token_env")}
    names |= set(((doc.get("chat") or {}).get("secrets_env") or {}).values())
    return sorted(name for name in names if name)


def split_incident_id(incident_id: str, doc: dict[str, Any]) -> tuple[str, int]:
    """Turn '<repo-alias>-<number>' into the code-host repository and issue number."""
    match = INCIDENT_ID.match(incident_id)
    if not match:
        raise SiteError(f"'{incident_id}' is not an incident id; expected <repo-alias>-<number>")
    alias, number = match.group(1), int(match.group(2))
    repo = doc["repos"].get(alias)
    if repo is None:
        raise SiteError(f"incident id '{incident_id}': repo alias '{alias}' is not in repos")
    return repo["repo"], number


def is_private_repo(name: str, doc: dict[str, Any]) -> bool:
    """Whether the site lists a code-host repository as private. Unknown is not."""
    return any(repo["repo"] == name and repo["visibility"] == "private" for repo in doc["repos"].values())


# Set by the chat gateway for a security triage's conversation, for life: the private repositories it may write to.
# Its content is unfixed vulnerabilities, and the site's tracker may be public (ADR 0029).
PRIVATE_ENV = "SRE_HARNESS_PRIVATE"
CONTENT_WRITES = {
    (noun, verb)
    for noun in ("issue", "pr")
    for verb in ("create", "comment", "edit", "close", "reopen", "transfer", "review", "merge")
}


def check_private_write(args: list[str]) -> None:
    """In a security triage's conversation, refuse to write to any repository not listed as private."""
    allowed = os.environ.get(PRIVATE_ENV)
    if allowed is None or tuple(args[:2]) not in CONTENT_WRITES:
        return
    target = args[args.index("--repo") + 1] if "--repo" in args[:-1] else ""
    if target.lower() not in {name.lower() for name in allowed.split(",") if name}:
        raise SiteError(
            "this conversation is about vulnerabilities; it may write only to a private repository, "
            f"not {target or 'an unnamed one'}"
        )


def run_gh(args: list[str], stdin: str | None = None, timeout: float | None = None) -> str:
    """Run the gh CLI and return its stdout. Raises SiteError with gh's own message on failure."""
    check_private_write(args)
    gh = shutil.which("gh")
    if not gh:
        raise SiteError("the gh CLI is not installed")
    try:
        done = subprocess.run(  # noqa: S603
            [gh, *args], input=stdin, capture_output=True, text=True, check=False, timeout=timeout
        )
    except subprocess.TimeoutExpired as exc:
        raise SiteError(f"gh {' '.join(args[:2])} timed out after {timeout}s") from exc
    if done.returncode != 0:
        lines = [line.strip() for line in done.stderr.strip().splitlines() if line.strip()]
        # gh puts the cause first ('unknown command', 'HTTP 403: …') and sometimes a hint or a
        # usage listing after it, so the last line alone can be meaningless.
        detail = "no output" if not lines else lines[0] if len(lines) == 1 else f"{lines[0]} … {lines[-1]}"
        raise SiteError(f"gh {' '.join(args[:2])} failed: {detail}")
    return done.stdout


def utc_now() -> datetime:
    """Current time, second precision, in UTC."""
    return datetime.now(UTC).replace(microsecond=0)


def parse_utc(text: str) -> datetime:
    """Parse an ISO 8601 time. A time with no offset is taken as UTC."""
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC).replace(microsecond=0)


def iso_utc(moment: datetime) -> str:
    """ISO 8601 in UTC with a 'Z' suffix."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_clock(moment: datetime, timezone: str) -> str:
    """'HH:MM ZZZ' in the site's time zone, for lines people read."""
    return moment.astimezone(ZoneInfo(timezone)).strftime("%H:%M %Z")


def incident_state_path(incident_id: str) -> Path:
    """Where one incident's local state is kept."""
    return state_dir() / "incidents" / f"{incident_id}.json"


def read_incident_state(incident_id: str | None = None) -> dict[str, Any]:
    """Load local state for an incident, or for the current one when no id is given."""
    if incident_id is None:
        if os.environ.get(NO_CURRENT_ENV):
            # Every chat session shares one pointer; another session's open can move it between turns.
            raise SiteError("this session is driven from chat; pass --incident <id>")
        pointer = state_dir() / "current"
        if not pointer.is_file():
            raise SiteError("no current incident; open one with incident.py open, or pass --incident")
        incident_id = pointer.read_text(encoding="utf-8").strip()
    path = incident_state_path(incident_id)
    if not path.is_file():
        raise SiteError(f"no local state for incident '{incident_id}'; run incident.py attach {incident_id}")
    return json.loads(path.read_text(encoding="utf-8"))


def write_incident_state(state: dict[str, Any], make_current: bool = True) -> None:
    """Persist local state for an incident and, by default, make it the current one."""
    path = incident_state_path(state["id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    if make_current:
        (state_dir() / "current").write_text(state["id"] + "\n", encoding="utf-8")


def incident_after_subcommand(subparsers: Any) -> None:
    """Accept --incident after each subcommand as well as before it.

    The chat policy allows calls by prefix ('audit.py commit *'), so a chat
    session must be able to name its incident after the subcommand. The value
    is only set when given there, so one given before the subcommand stands.
    """
    for one in subparsers.choices.values():
        one.add_argument("--incident", default=argparse.SUPPRESS, help="<repo-alias>-<number>")


TRIAGE_ENV = "SRE_HARNESS_TRIAGE"
# Set by the chat gateway: scripts must be told which incident to touch, never use the current pointer.
NO_CURRENT_ENV = "SRE_HARNESS_NO_CURRENT"


def from_chat() -> bool:
    """Whether this process runs under the chat gateway, which sets NO_CURRENT_ENV for every agent."""
    return bool(os.environ.get(NO_CURRENT_ENV))


# Set by the chat gateway for a session that runs under the question rules (a question, a quiet security triage):
# read-only for life (ADR 0022). Scripts that write to an incident's state refuse while it is set.
READONLY_ENV = "SRE_HARNESS_READONLY"


def read_only() -> bool:
    """Whether this process runs in a read-only chat session, which may write to no incident."""
    return bool(os.environ.get(READONLY_ENV))


TRIAGE_TOKEN = re.compile(r"^[0-9a-f]{32}$")


def triage_token() -> str | None:
    """The token of the unattended triage this process runs in, or None outside one.

    The chat gateway sets SRE_HARNESS_TRIAGE to a random token per triage
    conversation. A value of the wrong shape still means 'in a triage': it
    matches no record, so every write is refused.
    """
    value = os.environ.get(TRIAGE_ENV)
    if value is None:
        return None
    return value if TRIAGE_TOKEN.match(value) else "invalid"


# A security triage session's token: it names the batch of issues the session may comment on (ADR 0029).
SECURITY_ENV = "SRE_HARNESS_SECURITY"


def security_token() -> str | None:
    """The token of the security triage session this process runs in, or None outside one."""
    value = os.environ.get(SECURITY_ENV)
    return value if value and TRIAGE_TOKEN.fullmatch(value) else None


def check_triage_write(state: dict[str, Any]) -> None:
    """Inside an unattended triage, refuse a write to any record but the open one that triage created.

    The triage's permission rules allow the timeline and 'incident.py set',
    which take --incident. Without this check the session could write
    unreviewed text into an incident a person owns, or into another triage,
    by naming it. 'open --auto' stamps the record with the session's token;
    only that record, while still open, can be written.
    """
    token = triage_token()
    if token is None:
        return
    finished = state.get("status") == "resolved" or state.get("promoted_to") or state.get("dismissed")
    if state.get("triage_token") != token or finished:
        raise SiteError(
            f"this session is an unattended triage; it may write only to the open record it created, not {state['id']}"
        )


def guarded(action: Callable[[], int]) -> int:
    """Run a command body; a SiteError becomes a message on stderr and exit code 2."""
    try:
        return action()
    except SiteError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
