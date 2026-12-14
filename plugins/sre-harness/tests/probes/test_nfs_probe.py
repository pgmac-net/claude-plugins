"""Tests for probes/nfs_probe.py (ansible#381). Mounts and servers are mocked.

Run: uv run --with pytest pytest tests/probes/test_nfs_probe.py
"""

# pylint: disable=missing-function-docstring
import errno
import importlib.util
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "probes" / "nfs_probe.py"
SPEC = importlib.util.spec_from_file_location("nfs_probe", SCRIPT)
nfs_probe = importlib.util.module_from_spec(SPEC)
sys.modules["nfs_probe"] = nfs_probe
SPEC.loader.exec_module(nfs_probe)  # type: ignore[union-attr]


def make_probe(tmp_path, **overrides):
    """Probe whose held mount is a temp dir, with short deadlines."""
    held = tmp_path / "held"
    (held / ".sre-probe").mkdir(parents=True)
    cfg = nfs_probe.Config(
        held_mount=str(held),
        fresh_mount=str(tmp_path / "fresh"),
        net_deadline=0.5,
        io_deadline=0.5,
        cycle_ceiling=3.0,
        **overrides,
    )
    return nfs_probe.NfsProbe(cfg)


def ok_step(_limit):
    """A step that passes."""


def test_cycle_runs_steps_in_order_and_passes(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    seen = []
    for name in (
        "check_ports",
        "check_showmount",
        "check_fresh_mount",
        "check_held_handle",
    ):
        monkeypatch.setattr(probe, name, lambda _limit, n=name: seen.append(n))
    result = probe.run_cycle()
    assert result.ok
    assert seen == [
        "check_ports",
        "check_showmount",
        "check_fresh_mount",
        "check_held_handle",
    ]


def test_cycle_stops_at_first_failure(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    called = []

    def bad(_limit):
        raise nfs_probe.StepError("showmount", "mountd down")

    monkeypatch.setattr(probe, "check_ports", ok_step)
    monkeypatch.setattr(probe, "check_showmount", bad)
    monkeypatch.setattr(probe, "check_fresh_mount", lambda _l: called.append("fresh"))
    monkeypatch.setattr(probe, "check_held_handle", lambda _l: called.append("held"))
    result = probe.run_cycle()
    assert (result.ok, result.step, result.detail) == (
        False,
        "showmount",
        "mountd down",
    )
    assert not called


def test_unexpected_exception_is_a_failure_not_a_crash(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)

    def boom(_limit):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(probe, "check_ports", boom)
    result = probe.run_cycle()
    assert not result.ok
    assert result.step == "tcp"
    assert "kaboom" in result.detail


def test_cycle_ceiling_stops_remaining_steps(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    probe.config.cycle_ceiling = 0.05
    monkeypatch.setattr(probe, "check_ports", lambda _l: time.sleep(0.1))
    result = probe.run_cycle()
    assert (result.ok, result.step, result.detail) == (
        False,
        "showmount",
        "cycle ceiling reached",
    )


def test_hung_worker_is_abandoned_at_its_deadline():
    release = threading.Event()
    start = time.monotonic()
    with pytest.raises(nfs_probe.StepError) as err:
        nfs_probe.run_with_deadline(lambda: release.wait(5), 0.1, "held-handle")
    release.set()
    assert time.monotonic() - start < 1
    assert err.value.step == "held-handle"


def test_stuck_worker_blocks_the_next_cycle_until_it_returns(tmp_path):
    probe = make_probe(tmp_path)
    release = threading.Event()
    with pytest.raises(nfs_probe.StepError):
        probe._guarded(probe._held_lock, lambda: release.wait(5), 0.1, "held-handle")  # pylint: disable=protected-access
    with pytest.raises(nfs_probe.StepError) as err:
        probe._guarded(probe._held_lock, lambda: None, 0.1, "held-handle")  # pylint: disable=protected-access
    assert "still stuck" in err.value.detail
    release.set()
    time.sleep(0.1)
    probe._guarded(probe._held_lock, lambda: None, 0.1, "held-handle")  # pylint: disable=protected-access


def test_held_handle_round_trips_and_keeps_one_fd(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: "nfs")
    probe.check_held_handle(5)
    first_fd = probe._held_fd  # pylint: disable=protected-access
    probe.check_held_handle(5)
    assert first_fd is not None
    assert probe._held_fd == first_fd  # pylint: disable=protected-access


@pytest.mark.parametrize("code", [errno.ESTALE, errno.EIO])
def test_held_handle_failure_drops_and_reopens(tmp_path, monkeypatch, code):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: "nfs4")
    probe.check_held_handle(5)
    first_fd = probe._held_fd  # pylint: disable=protected-access
    real_pwrite = os.pwrite

    def stale(*_args):
        raise OSError(code, os.strerror(code))

    monkeypatch.setattr(os, "pwrite", stale)
    with pytest.raises(nfs_probe.StepError) as err:
        probe.check_held_handle(5)
    assert errno.errorcode[code] in err.value.detail
    assert probe._held_fd is None  # pylint: disable=protected-access
    monkeypatch.setattr(os, "pwrite", real_pwrite)
    probe.check_held_handle(5)
    assert probe._held_fd is not None  # pylint: disable=protected-access
    assert first_fd is not None


def test_held_handle_requires_an_nfs_mount(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: None)
    with pytest.raises(nfs_probe.StepError) as err:
        probe.check_held_handle(5)
    assert "not an NFS mount" in err.value.detail


def test_mount_fstype_reads_proc_mounts(tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text("nfs.example:export /mnt/held nfs rw 0 0\n/dev/sda1 / ext4 rw 0 0\ntmpfs /storage tmpfs rw 0 0\n")
    assert nfs_probe.mount_fstype("/mnt/held", str(mounts)) == "nfs"
    assert nfs_probe.mount_fstype("/mnt/held/", str(mounts)) == "nfs"
    assert nfs_probe.mount_fstype("/storage/Qmultimedia", str(mounts)) is None


def completed(stdout="", stderr="", returncode=0):
    """A fake CompletedProcess."""
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def test_showmount_needs_the_probe_export(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    listing = "Export list for nfs.example:\n/export   \n/Qmultimedia\n"
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_k: completed(listing))
    probe.check_showmount(5)
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_k: completed("Export list for nfs.example:\n/other\n"))
    with pytest.raises(nfs_probe.StepError) as err:
        probe.check_showmount(5)
    assert "not exported" in err.value.detail


def test_showmount_failure_and_timeout(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_k: completed(stderr="RPC: Port mapper failure", returncode=1),
    )
    with pytest.raises(nfs_probe.StepError) as err:
        probe.check_showmount(5)
    assert "Port mapper" in err.value.detail

    def hang(*_a, **_k):
        raise subprocess.TimeoutExpired("showmount", 1)

    monkeypatch.setattr(subprocess, "run", hang)
    with pytest.raises(nfs_probe.StepError):
        probe.check_showmount(5)


def test_ports_fail_when_a_port_is_closed(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    opened = []

    def connect(address, timeout):
        assert timeout <= 0.5
        if address[1] == 111:
            raise ConnectionRefusedError("refused")
        opened.append(address[1])
        return type("S", (), {"close": lambda self: None})()

    monkeypatch.setattr(nfs_probe.socket, "create_connection", connect)
    with pytest.raises(nfs_probe.StepError) as err:
        probe.check_ports(5)
    assert opened == [2049]
    assert ":111" in err.value.detail


def test_fresh_mount_failure_reports_and_never_writes(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: None)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_k: completed(stderr="mount.nfs: Stale file handle", returncode=32),
    )
    with pytest.raises(nfs_probe.StepError) as err:
        probe.check_fresh_mount(5)
    assert err.value.step == "fresh-mount"
    assert "Stale file handle" in err.value.detail


def test_fresh_mount_leftover_is_lazily_unmounted_and_fails(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: "nfs")
    commands = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_k: commands.append(cmd) or completed())
    with pytest.raises(nfs_probe.StepError) as err:
        probe.check_fresh_mount(5)
    assert commands == [["umount", "-l", probe.config.fresh_mount]]
    assert "leftover" in err.value.detail


def test_fresh_mount_success_mounts_writes_and_unmounts(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    fresh = Path(probe.config.fresh_mount)
    (fresh / ".sre-probe").mkdir(parents=True)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: None)
    commands = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_k: commands.append(cmd[0]) or completed())
    probe.check_fresh_mount(5)
    assert commands == ["mount", "umount"]
    assert (fresh / ".sre-probe" / "fresh").read_text().strip().isdigit()


def test_fresh_mount_io_error_still_unmounts(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)  # fresh dir does not exist, so the write fails
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: None)
    commands = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_k: commands.append(cmd[0]) or completed())
    with pytest.raises(nfs_probe.StepError):
        probe.check_fresh_mount(5)
    assert commands == ["mount", "umount"]


def test_render_is_none_before_the_first_cycle(tmp_path):
    assert make_probe(tmp_path).render() is None


def test_render_reports_two_series(tmp_path):
    probe = make_probe(tmp_path)
    probe.record(nfs_probe.CycleResult(True, "", "", 1.5))
    text = probe.render()
    assert "probe_success 1\n" in text
    assert "probe_duration_seconds 1.500\n" in text
    series = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert len(series) == 2


def test_render_reports_failure(tmp_path):
    probe = make_probe(tmp_path)
    probe.record(nfs_probe.CycleResult(False, "tcp", "refused", 0.2))
    assert "probe_success 0\n" in probe.render()


def test_stale_result_reads_as_failing(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    clock = [1000.0]
    monkeypatch.setattr(nfs_probe.time, "monotonic", lambda: clock[0])
    probe.record(nfs_probe.CycleResult(True, "", "", 1.0))
    clock[0] += 150
    assert "probe_success 1\n" in probe.render()
    clock[0] += 1
    assert "probe_success 0\n" in probe.render()


def test_parse_args_defaults_match_the_plan():
    cfg = nfs_probe.parse_args([])
    assert cfg.export == "/export"
    assert cfg.interval == 60.0
    assert cfg.net_deadline == 10.0
    assert cfg.io_deadline == 20.0
    assert cfg.cycle_ceiling == 45.0
    assert cfg.stale_after == 150.0
    assert cfg.port == 9469


def test_parse_args_overrides():
    cfg = nfs_probe.parse_args(["--port", "9999", "--server", "other"])
    assert (cfg.port, cfg.server) == (9999, "other")


def test_cleanup_unmounts_a_leftover_fresh_mount(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: "nfs")
    commands = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_k: commands.append(cmd) or completed())
    probe.cleanup()
    assert probe.stopping.is_set()
    assert commands == [["umount", probe.config.fresh_mount]]


def test_cleanup_falls_back_to_a_lazy_unmount(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: "nfs")
    commands = []

    def run(cmd, **_k):
        commands.append(cmd)
        return completed(stderr="busy", returncode=32) if len(commands) == 1 else completed()

    monkeypatch.setattr(subprocess, "run", run)
    probe.cleanup()
    assert commands == [
        ["umount", probe.config.fresh_mount],
        ["umount", "-l", probe.config.fresh_mount],
    ]


def test_cleanup_does_nothing_when_not_mounted(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: None)
    commands = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_k: commands.append(cmd) or completed())
    probe.cleanup()
    assert not commands


def test_cleanup_waits_for_an_in_flight_cycle(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: "nfs")
    times = {}

    def run(_cmd, **_k):
        times["umount"] = time.monotonic()
        return completed()

    monkeypatch.setattr(subprocess, "run", run)
    holding = threading.Event()

    def in_flight_cycle():
        with probe._cycle_lock:  # pylint: disable=protected-access
            holding.set()
            time.sleep(0.3)
            times["released"] = time.monotonic()

    threading.Thread(target=in_flight_cycle).start()
    holding.wait(2)
    probe.cleanup()
    assert times["umount"] >= times["released"]


def test_stopping_aborts_a_cycle_before_any_step(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    called = []
    monkeypatch.setattr(probe, "check_ports", lambda _l: called.append("tcp"))
    probe.stopping.set()
    result = probe.run_cycle()
    assert (result.ok, result.detail) == (False, "shutting down")
    assert not called


def test_loop_does_not_record_a_cycle_cut_short_by_shutdown(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)

    def cycle():
        probe.stopping.set()
        return nfs_probe.CycleResult(False, "tcp", "shutting down", 0.0)

    monkeypatch.setattr(probe, "run_cycle", cycle)
    probe.loop(threading.Event())
    assert probe.render() is None


def test_sigterm_stops_the_service_cleanly(tmp_path):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    cmd = [
        sys.executable,
        str(SCRIPT),
        "--port",
        str(port),
        "--server",
        "127.0.0.1",
        "--fresh-mount",
        str(tmp_path / "fresh"),
        "--held-mount",
        str(tmp_path / "held"),
        "--net-deadline",
        "1",
    ]
    proc = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True)  # pylint: disable=consider-using-with
    try:
        # The first cycle runs in its own thread and may log before "serving",
        # so read until it appears (a bounded number of lines, stopping at it).
        seen = []
        while len(seen) < 5 and not any("serving" in line for line in seen):
            seen.append(proc.stderr.readline())
        assert any("serving" in line for line in seen), seen
        proc.send_signal(signal.SIGTERM)
        out = proc.communicate(timeout=15)[1]
        assert proc.returncode == 0
        assert "stopped" in out
    finally:
        if proc.poll() is None:  # never leave the child, or the suite, hanging
            proc.kill()
            proc.wait()


def test_listen_defaults_to_localhost_and_can_be_widened():
    # In the probe stack's container the probe listens on all interfaces so Alloy can scrape it
    # over the compose network; nothing publishes the port on the host (homelabia#504).
    assert nfs_probe.parse_args([]).listen == "127.0.0.1"
    assert nfs_probe.parse_args(["--listen", "0.0.0.0"]).listen == "0.0.0.0"  # noqa: S104


def test_a_tmpfs_mount_point_is_not_a_leftover_mount(tmp_path, monkeypatch):
    # In the container the fresh-mount point is a tmpfs on the read-only root (homelabia#504):
    # it must not be mistaken for a leftover NFS mount and lazily unmounted.
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: "tmpfs")
    commands = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_k: commands.append(cmd) or completed())
    monkeypatch.setattr(probe, "_fresh_roundtrip", lambda: None)
    probe.check_fresh_mount(5)
    assert commands == [["mount", probe.config.fresh_mount], ["umount", probe.config.fresh_mount]]


def test_cleanup_leaves_a_tmpfs_mount_point_alone(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    monkeypatch.setattr(nfs_probe, "mount_fstype", lambda _path: "tmpfs")
    commands = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_k: commands.append(cmd) or completed())
    probe.cleanup()
    assert not commands


def test_mount_fstype_reports_the_topmost_mount(tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text(
        "tmpfs /var/lib/sre-probe/fresh tmpfs rw 0 0\nnfs.example:export /var/lib/sre-probe/fresh nfs rw 0 0\n"
    )
    assert nfs_probe.mount_fstype("/var/lib/sre-probe/fresh", str(mounts)) == "nfs"
