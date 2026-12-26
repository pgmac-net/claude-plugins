"""Where 'timeline.py export --out' may write (homelabia#733): from chat it runs without approval."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
import sre_common
import timeline


@pytest.fixture(name="export")
def fixture_export(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Runs the command; the site and the tracker are stand-ins. tmp_path holds home, temp, evidence and site."""
    for name in ("home", "temp", "site"):
        (tmp_path / name).mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "home" / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "temp" / "state"))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "temp"))
    doc = {"incident": {"evidence_dir": str(tmp_path / "evidence"), "timezone": "Etc/UTC"}}
    asked: list[str] = []
    monkeypatch.setattr(timeline, "load_site", lambda _explicit: (tmp_path / "site", doc))
    monkeypatch.setattr(sre_common, "read_incident_state", lambda _incident: {"id": "example-7"})
    monkeypatch.setattr(timeline, "fetch", lambda *_args: asked.append("tracker") or [])
    monkeypatch.setattr(timeline, "export", lambda *_args: "the timeline\n")

    def run(out: Path | str) -> int:
        return timeline.main(["export", "--incident", "example-7", "--out", str(out)])

    run.asked = asked  # type: ignore[attr-defined]
    return run


@pytest.fixture(name="chat")
def fixture_chat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(sre_common.NO_CURRENT_ENV, "1")


@pytest.mark.usefixtures("chat")
@pytest.mark.parametrize("where", ["temp/t.md", "evidence/example-7/t.md", "temp/../evidence/t.MD"])
def test_from_chat_it_writes_under_the_evidence_and_temp_directories(export, tmp_path, where):
    assert export(tmp_path / where) == 0
    assert (tmp_path / where).resolve().read_text(encoding="utf-8") == "the timeline\n"


@pytest.mark.usefixtures("chat")
@pytest.mark.parametrize(
    ("where", "why"),
    [
        ("site/README.md", "only under"),
        ("home/notes.md", "only under"),
        ("temp/../site/README.md", "only under"),
        ("evidence/../site/README.md", "only under"),
        ("evidence-2/t.md", "only under"),
        ("temp/link.md", "only under"),
        ("temp/linked/README.md", "only under"),
        ("temp/new-link.md", "only under"),
        ("temp/state/sre-harness/t.md", "chat policy denies"),
        ("temp/folder.md", "not a regular file"),
        ("temp/t.sh", ".md file"),
        ("temp/t", ".md file"),
        ("temp/site.yaml", ".md file"),
    ],
)
def test_from_chat_it_writes_nowhere_else(export, tmp_path, capsys, where, why):
    readme = tmp_path / "site" / "README.md"
    readme.write_text("kept", encoding="utf-8")
    (tmp_path / "temp" / "link.md").symlink_to(readme)
    (tmp_path / "temp" / "linked").symlink_to(tmp_path / "site")
    (tmp_path / "temp" / "new-link.md").symlink_to(tmp_path / "home" / "new.md")
    (tmp_path / "temp" / "folder.md").mkdir()
    before = sorted(tmp_path.rglob("*"))
    assert export(tmp_path / where) == 2
    assert why in capsys.readouterr().err
    assert sorted(tmp_path.rglob("*")) == before
    assert readme.read_text(encoding="utf-8") == "kept"
    assert export.asked == [], "a refused path is refused before the tracker is read"


@pytest.mark.usefixtures("chat")
def test_from_chat_a_home_path_is_refused(export, tmp_path):
    assert export("~/notes.md") == 2
    assert not (tmp_path / "home" / "notes.md").exists()


@pytest.mark.parametrize("where", ["site/timeline.txt", "home/notes.md"])
def test_a_person_may_write_anywhere(export, tmp_path, monkeypatch, where):
    monkeypatch.delenv(sre_common.NO_CURRENT_ENV, raising=False)
    assert export(tmp_path / where) == 0
    assert (tmp_path / where).read_text(encoding="utf-8") == "the timeline\n"
