"""Tests for probes/compose.yaml (homelabia#504, homelabia#647).

Run: uv run --with pytest --with pyyaml pytest tests/probes/test_compose.py
"""

# pylint: disable=missing-function-docstring
import re
from pathlib import Path

import yaml

COMPOSE = Path(__file__).resolve().parents[2] / "probes" / "compose.yaml"

# Files Nagios replaces by rename(). A bind mount of one of them pins the inode it had when the
# container started, so the container reads a frozen copy (homelabia#647). Mount the directory.
RENAMED_BY_NAGIOS = ("status.dat", "retention.dat", "objects.cache", "nagios.cmd", ".last")


def services():
    return yaml.safe_load(COMPOSE.read_text())["services"]


def short_volumes(service):
    """Each short-syntax volume as (source, target, options), with ${...} kept whole."""
    out = []
    for entry in service.get("volumes", []):
        if not isinstance(entry, str):
            continue
        parts = re.findall(r"\$\{[^}]*\}[^:]*|[^:]+", entry)
        source, target = parts[0], parts[1]
        out.append((source, target, parts[2] if len(parts) > 2 else ""))
    return out


def test_no_service_bind_mounts_a_file_nagios_renames():
    for name, service in services().items():
        for _source, target, _options in short_volumes(service):
            assert not target.endswith(RENAMED_BY_NAGIOS), f"{name} mounts {target} as a file"


def test_alerting_probe_mounts_only_the_canary_records_read_only():
    # Nagios' status comes over statusjson.cgi (homelabia#649); only the delivery records are
    # files, and their directory is mounted, not them.
    probe = services()["alerting-probe"]
    assert short_volumes(probe) == [("${SRE_NAGIOS_VAR_DIR:?}/sre-canary", "/nagios/sre-canary", "ro")]
    assert probe["secrets"] == ["nagios-probe-password"]


def test_alerting_canary_reaches_nagios_only_over_http():
    # No command pipe, no borrowed group: cmd.cgi scopes the canary's login (homelabia#621, #649).
    canary = services()["alerting-canary"]
    assert "volumes" not in canary
    assert "group_add" not in canary
    assert "network_mode" not in canary
    assert canary["networks"] == ["probes"]
    assert canary["secrets"] == ["nagios-canary-password"]


def test_the_two_nagios_logins_are_separate_secrets():
    secrets = yaml.safe_load(COMPOSE.read_text())["secrets"]
    assert secrets["nagios-probe-password"]["file"] == "${SRE_SECRETS_DIR:?}/nagios-probe-password"
    assert secrets["nagios-canary-password"]["file"] == "${SRE_SECRETS_DIR:?}/nagios-canary-password"
