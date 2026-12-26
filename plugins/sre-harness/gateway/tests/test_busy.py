"""Whether the gateway is busy, for a deploy to read: busy.json and `sre-gateway --busy` (homelabia#662)."""

from __future__ import annotations

import asyncio
import json
import time

import pytest

from fakes import settle
from sre_gateway import __main__ as gateway_main
from sre_gateway import busy, heartbeat
from sre_gateway.agent import Text
from sre_gateway.chat import Click, Incoming
from test_commands import started  # pylint: disable=wrong-import-order
from test_gateway import OWNER, opened  # pylint: disable=wrong-import-order

NOW = 1_000_000.0


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def seen(gateway) -> busy.Snapshot:
    """What a deploy would read right now: the file the gateway has written."""
    snapshot = busy.read(gateway.settings.state_dir / busy.FILE, time.time())
    assert snapshot is not None, "the gateway wrote no fresh busy file"
    return snapshot


# --- the file --------------------------------------------------------------------------------


def test_a_snapshot_round_trips(tmp_path):
    path = tmp_path / "gateway" / busy.FILE
    busy.write(path, NOW, busy.Snapshot(("incidents-7", "a2"), 1, 2, 3))
    assert busy.read(path, NOW + 5) == busy.Snapshot(("incidents-7", "a2"), 1, 2, 3)


def test_a_stale_missing_or_garbled_file_says_nothing(tmp_path):
    path = tmp_path / busy.FILE
    assert busy.read(path, NOW) is None
    busy.write(path, NOW, busy.Snapshot(("a1",)))
    assert busy.read(path, NOW + heartbeat.STALE_SECONDS + 1) is None
    for text in ("not json", "{}", '{"written": 1}', '{"written": 1, "turns": 5, "approvals": 0, "questions": 0}'):
        path.write_text(text, encoding="utf-8")
        assert busy.read(path, NOW) is None
    path.write_text(json.dumps({"written": NOW, "turns": [], "approvals": -1, "questions": 0}), encoding="utf-8")
    assert busy.read(path, NOW) is None


def test_a_file_from_before_triages_were_counted_is_still_read(tmp_path):
    path = tmp_path / busy.FILE
    old = {"written": NOW, "turns": ["a1"], "approvals": 0, "questions": 0}
    path.write_text(json.dumps(old), encoding="utf-8")
    assert busy.read(path, NOW) == busy.Snapshot(("a1",))
    path.write_text(json.dumps({**old, "triages": -1}), encoding="utf-8")
    assert busy.read(path, NOW) is None


def test_only_ids_and_counts_reach_the_file_and_the_line(tmp_path):
    path = tmp_path / busy.FILE
    busy.write(path, NOW, busy.Snapshot(("web-1; rm -rf / # \x1b[31m",), 1, 0))
    body = json.loads(path.read_text(encoding="utf-8"))
    assert set(body) == {"written", "turns", "approvals", "questions", "triages"}
    # No escape byte, bracket, space or shell metacharacter survives: only what an id is made of.
    assert body["turns"] == ["web-1rm-rf31m"]
    line = busy.summary(busy.read(path, NOW) or busy.Snapshot())
    assert line == "busy: 1 agent turn running (web-1rm-rf31m), 1 approval pending"
    assert all(ch.isprintable() for ch in line) and "\x1b" not in line


@pytest.mark.parametrize(
    ("snapshot", "line"),
    [
        (busy.Snapshot(), "idle: nothing in flight"),
        (busy.Snapshot(("incidents-7",)), "busy: 1 agent turn running (incidents-7)"),
        (busy.Snapshot((), 2), "busy: 2 approvals pending"),
        (busy.Snapshot((), 0, 1), "busy: 1 question open"),
        (busy.Snapshot((), 0, 0, 1), "busy: 1 security triage running"),
        (busy.Snapshot((), 0, 1, 2), "busy: 1 question open, 2 security triages running"),
        (
            busy.Snapshot(("catalog-197", "a2"), 1, 1),
            "busy: 2 agent turns running (catalog-197, a2), 1 approval pending, 1 question open",
        ),
        (busy.Snapshot(tuple(f"t{n}" for n in range(8))), "busy: 8 agent turns running (t0, t1, t2, t3, t4, …)"),
    ],
)
def test_the_summary_says_what_is_busy(snapshot, line):
    assert busy.summary(snapshot) == line


# --- what a deploy reads ---------------------------------------------------------------------


def fresh(tmp_path, snapshot):
    heartbeat.beat(tmp_path / heartbeat.FILE, NOW)
    busy.write(tmp_path / busy.FILE, NOW, snapshot)


def test_idle_is_zero(tmp_path):
    fresh(tmp_path, busy.Snapshot())
    assert busy.check(tmp_path, NOW + 10) == (0, "idle: nothing in flight")


def test_busy_is_three_and_names_what(tmp_path):
    fresh(tmp_path, busy.Snapshot(("catalog-197",), 1))
    code, line = busy.check(tmp_path, NOW + 10)
    assert code == 3
    assert line == "busy: 1 agent turn running (catalog-197), 1 approval pending"


def test_no_heartbeat_means_cannot_tell_even_if_the_file_says_busy(tmp_path):
    busy.write(tmp_path / busy.FILE, NOW, busy.Snapshot(("a1",)))
    code, line = busy.check(tmp_path, NOW + 10)
    assert code == 4 and line.startswith("cannot tell")


def test_a_stale_heartbeat_means_cannot_tell(tmp_path):
    fresh(tmp_path, busy.Snapshot(("a1",)))
    assert busy.check(tmp_path, NOW + heartbeat.STALE_SECONDS + 1)[0] == 4


def test_a_beating_gateway_with_no_busy_file_means_cannot_tell(tmp_path):
    heartbeat.beat(tmp_path / heartbeat.FILE, NOW)
    assert busy.check(tmp_path, NOW + 10) == (4, "cannot tell: no fresh busy file")


def test_the_flag_prints_the_line_and_exits_with_the_code(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(gateway_main.STATE_ENV, str(tmp_path))
    heartbeat.beat(tmp_path / heartbeat.FILE, time.time())
    busy.write(tmp_path / busy.FILE, time.time(), busy.Snapshot(("incidents-7",)))
    assert gateway_main.main(["--busy"]) == 3
    assert capsys.readouterr().out.strip() == "busy: 1 agent turn running (incidents-7)"
    busy.write(tmp_path / busy.FILE, time.time(), busy.Snapshot())
    assert gateway_main.main(["--busy"]) == 0
    (tmp_path / busy.FILE).unlink()
    assert gateway_main.main(["--busy"]) == 4


# --- the gateway publishes it ----------------------------------------------------------------


async def test_a_gateway_with_several_idle_incidents_is_idle(state):
    gateway, _c, _t, _log, _ask = await started(
        state, [[Text("ok")], [Text("ok")], [Text("ok")]], "Web down", "Disk full", "DNS"
    )
    assert len(gateway.sessions) == 3
    assert not seen(gateway).busy
    await gateway.shutdown()


async def test_a_running_turn_is_busy_and_clears_when_it_ends(state):
    hold = asyncio.Event()
    gateway, _c, _t, _log, _ask = await started(state, [[("wait", hold)]], "Web down")
    session = next(iter(gateway.sessions.values()))
    snapshot = seen(gateway)
    assert snapshot.busy and snapshot.turns == (session.conv.incident or session.sid,)
    hold.set()
    await settle()
    assert not seen(gateway).busy
    await gateway.shutdown()


async def test_a_pending_approval_is_busy_and_clears_when_answered(state):
    script = [
        [
            Text("blast radius is web only."),
            ("ask", "Bash", {"command": "touch x", "description": "test: why it runs here"}, "t-9"),
        ]
    ]
    gateway, chat, _t, _records, session, _log = await opened(state, script)
    await gateway.on_message(Incoming(session.conv.channel, OWNER, "fix it", "50.0"))
    await settle()
    _place, view, _posted = chat.approvals[-1]
    assert seen(gateway).approvals == 1
    await gateway.on_click(Click(view.request_id, OWNER, "approve"))
    await settle()
    assert seen(gateway).approvals == 0
    await gateway.shutdown()


async def test_an_open_question_is_busy_and_clears_when_it_ends(state):
    gateway, _c, _t, _log, ask = await started(state, [[Text("answer")]])
    await ask("sre", "why is web slow?")
    assert seen(gateway).questions == 1
    session = next(s for s in gateway.sessions.values() if s.question)
    await gateway.questions.end(session, None, "test")
    assert seen(gateway).questions == 0
    await gateway.shutdown()


async def test_a_stopping_gateway_says_idle_whatever_is_still_running(state):
    hold = asyncio.Event()
    gateway, _c, _t, _log, _ask = await started(state, [[("wait", hold)]], "Web down")
    assert seen(gateway).busy
    await gateway.shutdown()
    assert not seen(gateway).busy
    hold.set()
    await settle()
    assert not seen(gateway).busy, "a turn unwinding after shutdown must not mark the gateway busy again"


async def test_the_file_is_rewritten_with_every_beat(state, monkeypatch):
    monkeypatch.setattr(heartbeat, "BEAT_SECONDS", 0.02)
    gateway, _c, _t, _log, _ask = await started(state, [])
    path = gateway.settings.state_dir / busy.FILE
    path.unlink(missing_ok=True)
    task = asyncio.create_task(gateway.busy_file.beat())
    await asyncio.sleep(0.1)
    assert path.exists()
    path.unlink()
    await asyncio.sleep(0.1)
    assert path.exists(), "the loop stopped rewriting the file"
    task.cancel()
    await gateway.shutdown()


async def test_a_file_that_cannot_be_written_never_stops_a_turn(state, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise OSError("read-only file system")

    monkeypatch.setattr(busy, "write", refuse)
    gateway, _c, _t, log, _ask = await started(state, [[Text("still ran")]], "Web down")
    assert log["messages"], "the agent's turn did not run"
    await gateway.shutdown()
