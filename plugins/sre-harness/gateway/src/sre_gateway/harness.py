"""The gateway's link to the sre-harness plugin it ships with.

The gateway reuses the plugin's own modules (site loading, validation, tool
policy, redaction, audit records) rather than restating them, so both always
agree. The plugin is the directory three levels above this package, unless
SRE_HARNESS_PLUGIN names another.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

PLUGIN_ROOT = Path(os.environ.get("SRE_HARNESS_PLUGIN") or Path(__file__).resolve().parents[3]).resolve()
SCRIPTS = PLUGIN_ROOT / "scripts"
if not (SCRIPTS / "sre_common.py").is_file():
    raise ImportError(f"no sre-harness scripts at {SCRIPTS}; set SRE_HARNESS_PLUGIN to the plugin directory")
sys.path.insert(0, str(SCRIPTS))

# pylint: disable=wrong-import-position,import-error
import alerts  # noqa: E402
import audit  # noqa: E402
import audit_hook  # noqa: E402
import chart_records  # noqa: E402
import chat_policy  # noqa: E402
import gateway_audit  # noqa: E402
import incident_summary  # noqa: E402
import private_files  # noqa: E402
import read_only  # noqa: E402
import redact  # noqa: E402
import security_triage  # noqa: E402
import share  # noqa: E402
import sre_common  # noqa: E402
import timeline  # noqa: E402
import timeline_graphic  # noqa: E402
import tool_policy  # noqa: E402
import validate_site  # noqa: E402

__all__ = [
    "PLUGIN_ROOT",
    "SCRIPTS",
    "alerts",
    "audit",
    "audit_hook",
    "gateway_audit",
    "chart_records",
    "chat_policy",
    "incident_summary",
    "private_files",
    "read_only",
    "redact",
    "security_triage",
    "share",
    "sre_common",
    "timeline",
    "timeline_graphic",
    "tool_policy",
    "validate_site",
]

SCRIPT_CALL = re.compile(r"\s*(?:uv run|python3?)\s+(/[^\s'\"]*)/(\w+\.py)(?=\s|$)")
INCIDENT_CALL = re.compile(r"(?:^|\s)\S*/scripts/incident\.py\s+(open|attach|close|promote|dismiss)\b")
PHASE_CALL = re.compile(r"(?:^|\s)\S*/scripts/incident\.py\s[^\n]*\bset\b[^\n]*\s--phase(?:[\s=]|$)")
MILESTONE_CALL = re.compile(r"(?:^|\s)\S*/scripts/timeline\.py\s[^\n]*\badd\b[^\n]*\s--type[\s=]+milestone\b")
RESULT_LINE = re.compile(r'^\{"id":.*\}$', re.MULTILINE)
# A chart kept for an incident, or a note on one (homelabia#477): either may change the live charts view.
CHART_CALL = re.compile(
    r"(?:^|\s)\S*/scripts/chart\.py\s(?:[^\n]*\s)?(?:note\s|(?:prom|nagios)\s[^\n]*\s--incident(?:[\s=]|$))"
)
SHARE_CALL = re.compile(r"(?:^|\s)\S*/scripts/share\.py\s")
SHARE_LINE = re.compile(r'^\{.*"shared": "([0-9a-f]{64})".*\}$', re.MULTILINE)


def plugin_version() -> str:
    """The version in the plugin's manifest."""
    path = PLUGIN_ROOT / ".claude-plugin" / "plugin.json"
    try:
        return str(json.loads(path.read_text(encoding="utf-8"))["version"])
    except (OSError, ValueError, KeyError):
        return "unknown"


def moved_script(command: str) -> str | None:
    """The harness script a command runs by a full path where there is no file, or None."""
    match = SCRIPT_CALL.match(command)
    if not match:
        return None
    directory, name = match.groups()
    return name if (SCRIPTS / name).is_file() and not os.path.exists(os.path.join(directory, name)) else None


def incident_call(command: str) -> str | None:
    """Which incident.py subcommand a shell command runs: open, attach, close, promote or dismiss."""
    match = INCIDENT_CALL.search(command)
    return match.group(1) if match else None


def changes_timeline_graphic(command: str) -> bool:
    """Whether a shell command changes what the timeline graphic shows: a phase change or a milestone.

    A false match costs one redraw, so this is a plain text match.
    """
    return bool(PHASE_CALL.search(command) or MILESTONE_CALL.search(command))


def changes_charts_view(command: str) -> bool:
    """Whether a shell command may change the live charts view: a chart kept for an incident, or a note.

    A false match costs one refresh, so this is a plain text match.
    """
    return bool(CHART_CALL.search(command))


def opened_incident(output: str) -> dict[str, Any] | None:
    """The incident an 'incident.py open' or 'attach' run reports, confirmed against local state.

    The output alone is not trusted: the id must name a local incident state
    file that incident.py wrote, and the URL must match it.
    """
    for line in RESULT_LINE.findall(output):
        try:
            reported = json.loads(line)
        except ValueError:
            continue
        incident_id, url = reported.get("id"), reported.get("url")
        if not isinstance(incident_id, str) or not sre_common.INCIDENT_ID.match(incident_id):
            continue
        path = sre_common.incident_state_path(incident_id)
        if not path.is_file():
            continue
        state = json.loads(path.read_text(encoding="utf-8"))
        if state.get("url") == url:
            return state
    return None


def mark_security(incident_id: str) -> None:
    """Keep a security triage's record private at promotion, for one opened before records said so."""
    path = sre_common.incident_state_path(incident_id)
    if not path.is_file():
        return
    state = json.loads(path.read_text(encoding="utf-8"))
    if state.get("auto") and not state.get("security"):
        sre_common.write_incident_state({**state, "security": True}, make_current=False)


def share_call(command: str) -> bool:
    """Whether a shell command runs share.py (ADR 0027)."""
    return bool(SHARE_CALL.search(command))


def shared_images(output: str) -> list[dict[str, Any]]:
    """The images a share.py run spooled, confirmed against local state.

    The output only names a digest. The image must be in the spool, still be the type recorded and still hash
    to that digest (share.load_spooled), so nothing the agent prints can point the gateway at another file.
    """
    found = []
    for digest in dict.fromkeys(SHARE_LINE.findall(output)):
        spooled = share.load_spooled(digest)
        if spooled is not None:
            found.append(spooled)
    return found


def outbound_secrets(extra: dict[str, str] | None = None, names: list[str] | None = None) -> dict[str, str]:
    """Values to scrub from every message the gateway posts: credential variables and its own tokens."""
    found = redact.env_secrets(extra_names=names or [])
    for name, value in (extra or {}).items():
        if value and len(value) >= redact.MIN_ENV_SECRET_LENGTH:
            found[value] = name
    return found


SECRET_FILE_MAX = 16384


def secret_file_values(env: dict[str, str]) -> dict[str, str]:
    """Values of the files in SRE_HARNESS_SECRETS_DIR, keyed 'file:<name>', to scrub like the tokens.

    In the container (ADR 0036) some credentials exist only as files (the Grafana tokens, the graph
    signing key). They are scrubbed from what the gateway posts, as its environment tokens are. Only
    small regular files are read; a link or anything large is skipped, never followed.
    """
    folder = env.get(chat_policy.SECRETS_DIR_ENV, "").strip()
    if not folder:
        return {}
    found = {}
    try:
        entries = sorted(Path(folder).iterdir())
    except OSError:
        return {}
    for entry in entries:
        try:
            info = entry.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > SECRET_FILE_MAX:
                continue
            value = entry.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            continue
        if value:
            found[f"file:{entry.name}"] = value
    return found


def scrub(text: str, secrets: dict[str, str], limit: int | None = None) -> str:
    """Redact a message before it leaves the machine. No digest: a hash of the original is information about it."""
    return redact.redact_text(text, secrets, limit=limit, digest=False)
