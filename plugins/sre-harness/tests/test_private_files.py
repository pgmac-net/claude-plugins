"""private_files: atomic writes that never follow a link (homelabia#717)."""

from __future__ import annotations

import stat

import private_files
import pytest
from sre_common import SiteError


def _mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_the_file_and_its_directory_are_private(tmp_path):
    target = tmp_path / "state" / "deep" / "a.json"
    private_files.write_private(target, "text é\n")
    assert target.read_bytes() == "text é\n".encode()
    assert (_mode(target), _mode(target.parent)) == (0o600, 0o700)


def test_an_open_file_is_replaced_by_a_private_one(tmp_path):
    target = tmp_path / "a.png"
    target.write_bytes(b"old, and longer than the new")
    target.chmod(0o644)
    private_files.write_private(target, b"\x00new")
    assert target.read_bytes() == b"\x00new"
    assert _mode(target) == 0o600


@pytest.mark.parametrize("kind", [SiteError, OSError])
def test_a_link_is_refused_as_both_errors_callers_catch(tmp_path, kind):
    victim = tmp_path / "victim"
    victim.write_text("untouched", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(victim)
    with pytest.raises(kind, match="is a link; not writing through it"):
        private_files.write_private(link, "x")
    assert victim.read_text(encoding="utf-8") == "untouched"
    assert link.is_symlink()


def test_a_failed_write_keeps_the_old_file_and_leaves_nothing_behind(tmp_path, monkeypatch):
    target = tmp_path / "a.json"
    target.write_text("old", encoding="utf-8")

    def full(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(private_files.os, "replace", full)
    with pytest.raises(OSError, match="disk full"):
        private_files.replace(target, "new")
    assert [p.name for p in tmp_path.iterdir()] == ["a.json"]
    assert target.read_text(encoding="utf-8") == "old"


def test_replace_sets_the_mode_asked_for_and_leaves_the_directory_alone(tmp_path):
    tmp_path.chmod(0o750)
    private_files.replace(tmp_path / "token", "t", mode=0o640)
    assert (_mode(tmp_path / "token"), _mode(tmp_path)) == (0o640, 0o750)
