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


def test_alerting_probe_mounts_the_nagios_var_directory_read_only():
    volumes = short_volumes(services()["alerting-probe"])
    assert volumes == [("${SRE_NAGIOS_VAR_DIR:?}", "/nagios/var", "ro")]


def test_alerting_canary_mounts_the_command_directory_not_the_pipe():
    volumes = short_volumes(services()["alerting-canary"])
    assert volumes == [("${SRE_NAGIOS_RW_DIR:?}", "/nagios/rw", "")]
