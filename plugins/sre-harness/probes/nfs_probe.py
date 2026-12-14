#!/usr/bin/env python3
"""NFS write probe for the sre-harness nfs-storage journey (ansible#381).

Runs on a prober host outside the cluster, unprivileged (in the probe stack's
container it mounts through setuid mount.nfs and a container-local fstab). Every
interval it checks, in order, and stops at the first failure:

1. tcp          hal answers on TCP 2049 (nfsd) and 111 (rpcbind)
2. showmount    mountd answers and exports the probe export
3. fresh-mount  a fresh mount (fstab ``user,noauto`` entry) succeeds, a write
                is fsynced and read back, and the mount is torn down again
4. held-handle  a file handle kept open across cycles on the long-lived hard
                mount writes, fsyncs and reads back (a dead handle fails)

The result is served on ``/metrics`` as ``probe_success`` and
``probe_duration_seconds``; Alloy scrapes it and ships it. The failing step goes
to the journal, one line per failed cycle, and is not shipped as a series.

A check that hangs on a dead NFS server is abandoned at its deadline. If the
last finished cycle is older than ``stale_after`` seconds, ``probe_success`` is
reported as 0, so a wedged loop reads as failing and never serves a stale 1.
"""

from __future__ import annotations

import argparse
import errno
import logging
import os
import queue
import signal
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = logging.getLogger("nfs-probe")

NFS_TYPES = ("nfs", "nfs4")


class StepError(Exception):
    """A probe step failed; carries the step name for the journal."""

    def __init__(self, step: str, detail: str):
        super().__init__(f"{step}: {detail}")
        self.step = step
        self.detail = detail


@dataclass
class CycleResult:
    """Outcome of one probe cycle."""

    ok: bool
    step: str
    detail: str
    duration: float


# pylint: disable=too-many-instance-attributes
@dataclass
class Config:
    """Probe settings; the defaults match the approved plan (ansible#381)."""

    server: str = "nfs-server"
    export: str = "/export"
    fresh_mount: str = "/var/lib/sre-probe/fresh"
    held_mount: str = "/mnt/held"
    probe_dir: str = ".sre-probe"
    listen: str = "127.0.0.1"
    port: int = 9469
    interval: float = 60.0
    net_deadline: float = 10.0
    io_deadline: float = 20.0
    cycle_ceiling: float = 45.0
    stale_after: float = 150.0


def run_with_deadline(func, timeout: float, step: str):
    """Run func in a daemon thread; abandon it after timeout seconds.

    Reading or writing a hard NFS mount can block forever when the server
    stalls, so the check is never run on the caller's thread.
    """
    box: queue.Queue = queue.Queue(maxsize=1)

    def worker():
        try:
            box.put((True, func()))
        except Exception as exc:  # noqa: BLE001  # pylint: disable=broad-exception-caught
            box.put((False, exc))

    threading.Thread(target=worker, daemon=True).start()
    try:
        ok, value = box.get(timeout=timeout)
    except queue.Empty as exc:
        raise StepError(step, f"no answer within {timeout:g}s") from exc
    if ok:
        return value
    raise value


def mount_fstype(path: str, mounts: str = "/proc/mounts") -> str | None:
    """Return the filesystem type mounted exactly at path, or None.

    Reads /proc/mounts instead of stat()ing, which could hang on a dead mount.
    """
    found = None
    with open(mounts, encoding="utf-8") as handle:
        for line in handle:
            fields = line.split()
            if len(fields) >= 3 and fields[1].rstrip("/") == path.rstrip("/"):
                found = fields[2]
    return found


# pylint: disable-next=too-many-instance-attributes
class NfsProbe:
    """Runs the checks and keeps the last result for /metrics."""

    def __init__(self, config: Config):
        self.config = config
        self._held_fd: int | None = None
        self._held_lock = threading.Lock()
        self._fresh_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._cycle_lock = threading.Lock()
        self.stopping = threading.Event()
        self._last: CycleResult | None = None
        self._finished_at = 0.0

    # --- helpers ---------------------------------------------------------------
    def _budget(self, own: float, limit: float) -> float:
        return max(0.5, min(own, limit))

    def _guarded(self, lock: threading.Lock, func, timeout: float, step: str):
        """run_with_deadline, but refuse while an abandoned worker still holds lock."""
        if not lock.acquire(blocking=False):
            raise StepError(step, "an earlier check is still stuck on the server")

        def locked():
            try:
                return func()
            finally:
                lock.release()

        return run_with_deadline(locked, timeout, step)

    # --- steps -----------------------------------------------------------------
    def check_ports(self, limit: float) -> None:
        """Step 1: nfsd and rpcbind answer."""
        timeout = self._budget(self.config.net_deadline, limit)
        for port in (2049, 111):
            try:
                socket.create_connection((self.config.server, port), timeout=timeout).close()
            except OSError as exc:
                raise StepError("tcp", f"{self.config.server}:{port} {exc}") from exc

    def check_showmount(self, limit: float) -> None:
        """Step 2: mountd answers and exports the probe export."""
        timeout = self._budget(self.config.net_deadline, limit)
        try:
            proc = subprocess.run(
                ["showmount", "-e", self.config.server],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise StepError("showmount", str(exc)) from exc
        if proc.returncode != 0:
            raise StepError("showmount", proc.stderr.strip() or f"exit {proc.returncode}")
        exports = [line.split()[0] for line in proc.stdout.splitlines()[1:] if line.split()]
        if self.config.export not in exports:
            raise StepError("showmount", f"{self.config.export} not exported")

    def _umount(self, lazy: bool, timeout: float) -> str | None:
        cmd = ["umount", "-l", self.config.fresh_mount] if lazy else ["umount", self.config.fresh_mount]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return str(exc)
        return None if proc.returncode == 0 else (proc.stderr.strip() or f"exit {proc.returncode}")

    def _fresh_roundtrip(self) -> None:
        path = os.path.join(self.config.fresh_mount, self.config.probe_dir, "fresh")
        payload = f"{time.time_ns():020d}\n".encode()
        try:
            with open(path, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            with open(path, "rb") as handle:
                got = handle.read()
        except OSError as exc:
            raise StepError(
                "fresh-mount",
                f"{errno.errorcode.get(exc.errno, exc.errno)}: {exc.strerror}",
            ) from exc
        if got != payload:
            raise StepError("fresh-mount", "read-back mismatch")

    def check_fresh_mount(self, limit: float) -> None:
        """Step 3: a fresh mount works and is not stale."""
        timeout = self._budget(self.config.io_deadline, limit)
        # Only an NFS mount counts: in the container the mount point is itself a tmpfs (homelabia#504).
        if mount_fstype(self.config.fresh_mount) in NFS_TYPES:
            problem = self._umount(lazy=True, timeout=timeout)
            raise StepError("fresh-mount", f"leftover mount lazily unmounted ({problem or 'ok'})")
        try:
            proc = subprocess.run(
                ["mount", self.config.fresh_mount],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise StepError("fresh-mount", f"mount: {exc}") from exc
        if proc.returncode != 0:
            raise StepError("fresh-mount", f"mount: {proc.stderr.strip() or proc.returncode}")
        try:
            self._guarded(self._fresh_lock, self._fresh_roundtrip, timeout, "fresh-mount")
        finally:
            problem = self._umount(lazy=False, timeout=timeout)
            if problem:
                LOG.warning("step=fresh-mount umount failed: %s", problem)

    def _drop_held(self) -> None:
        if self._held_fd is not None:
            try:
                os.close(self._held_fd)
            except OSError:
                pass
            self._held_fd = None

    def _held_roundtrip(self) -> None:
        path = os.path.join(self.config.held_mount, self.config.probe_dir, "held")
        payload = f"{time.time_ns():020d}\n".encode()
        try:
            if self._held_fd is None:
                self._held_fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
            os.pwrite(self._held_fd, payload, 0)
            os.fsync(self._held_fd)
            got = os.pread(self._held_fd, len(payload), 0)
        except OSError as exc:
            self._drop_held()
            raise StepError(
                "held-handle",
                f"{errno.errorcode.get(exc.errno, exc.errno)}: {exc.strerror}",
            ) from exc
        if got != payload:
            self._drop_held()
            raise StepError("held-handle", "read-back mismatch")

    def check_held_handle(self, limit: float) -> None:
        """Step 4: a long-held handle still writes and reads back."""
        timeout = self._budget(self.config.io_deadline, limit)
        if mount_fstype(self.config.held_mount) not in NFS_TYPES:
            raise StepError("held-handle", f"{self.config.held_mount} is not an NFS mount")
        self._guarded(self._held_lock, self._held_roundtrip, timeout, "held-handle")

    # --- cycle -----------------------------------------------------------------
    def run_cycle(self) -> CycleResult:
        """Run every step in order; stop at the first failure."""
        with self._cycle_lock:
            return self._run_steps()

    def _run_steps(self) -> CycleResult:
        start = time.monotonic()
        deadline = start + self.config.cycle_ceiling
        steps = (
            ("tcp", self.check_ports),
            ("showmount", self.check_showmount),
            ("fresh-mount", self.check_fresh_mount),
            ("held-handle", self.check_held_handle),
        )
        for name, check in steps:
            if self.stopping.is_set():
                return CycleResult(False, name, "shutting down", time.monotonic() - start)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return CycleResult(False, name, "cycle ceiling reached", time.monotonic() - start)
            try:
                check(remaining)
            except StepError as exc:
                return CycleResult(False, exc.step, exc.detail, time.monotonic() - start)
            except Exception as exc:  # noqa: BLE001  # pylint: disable=broad-exception-caught
                return CycleResult(
                    False,
                    name,
                    f"unexpected {type(exc).__name__}: {exc}",
                    time.monotonic() - start,
                )
        return CycleResult(True, "", "", time.monotonic() - start)

    def record(self, result: CycleResult) -> None:
        """Store a finished cycle and log it if it failed."""
        with self._state_lock:
            self._last = result
            self._finished_at = time.monotonic()
        if not result.ok:
            LOG.error("step=%s err=%s", result.step, result.detail)

    def render(self) -> str | None:
        """Prometheus text for /metrics, or None before the first cycle."""
        with self._state_lock:
            last, finished = self._last, self._finished_at
        if last is None:
            return None
        fresh = (time.monotonic() - finished) <= self.config.stale_after
        success = 1 if (last.ok and fresh) else 0
        return (
            "# HELP probe_success Whether the last NFS probe cycle passed (0 if it is stale).\n"
            "# TYPE probe_success gauge\n"
            f"probe_success {success}\n"
            "# HELP probe_duration_seconds Duration of the last finished probe cycle.\n"
            "# TYPE probe_duration_seconds gauge\n"
            f"probe_duration_seconds {last.duration:.3f}\n"
        )

    def cleanup(self) -> None:
        """Stop cycling and make sure the fresh mount is not left mounted.

        Called on SIGTERM. A restart (every deploy) must not leave the fresh mount
        behind: the next start would find it and fail its first cycle. Waits for an
        in-flight cycle first (its steps are bounded by their deadlines), because it
        may be about to mount.
        """
        self.stopping.set()
        deadline = self.config.io_deadline + 5
        locked = self._cycle_lock.acquire(timeout=deadline)  # pylint: disable=consider-using-with
        try:
            if mount_fstype(self.config.fresh_mount) not in NFS_TYPES:
                return
            problem = self._umount(lazy=False, timeout=self.config.io_deadline)
            if problem:
                problem = self._umount(lazy=True, timeout=self.config.io_deadline)
            if problem:
                LOG.warning("shutdown: fresh mount not unmounted: %s", problem)
        finally:
            if locked:
                self._cycle_lock.release()

    def loop(self, stop: threading.Event) -> None:
        """Run a cycle every interval until stop is set."""
        while not stop.is_set():
            result = self.run_cycle()
            if self.stopping.is_set():
                return
            self.record(result)
            stop.wait(max(0.0, self.config.interval - result.duration))


def make_handler(probe: NfsProbe):
    """Build the /metrics request handler for probe."""

    class Handler(BaseHTTPRequestHandler):
        """Serves /metrics only."""

        def do_GET(self):  # pylint: disable=invalid-name
            """Answer GET /metrics; 503 before the first cycle has finished."""
            body = probe.render() if self.path == "/metrics" else None
            if body is None:
                self.send_response(404 if self.path != "/metrics" else 503)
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


def parse_args(argv=None) -> Config:
    """Build a Config from the command line."""
    defaults = Config()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name, value in vars(defaults).items():
        parser.add_argument(f"--{name.replace('_', '-')}", type=type(value), default=value)
    return Config(**vars(parser.parse_args(argv)))


def main(argv=None) -> None:
    """Start the probe loop and the /metrics server (localhost unless --listen says otherwise)."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    config = parse_args(argv)
    probe = NfsProbe(config)
    stop = threading.Event()
    server = ThreadingHTTPServer((config.listen, config.port), make_handler(probe))

    def on_signal(_signum, _frame):
        # server.shutdown() blocks until serve_forever returns, so it cannot run on
        # the thread that is inside serve_forever (this signal handler's thread).
        threading.Thread(target=server.shutdown, daemon=True).start()

    # Handlers first: a SIGTERM that arrives during startup (a deploy restarts the
    # unit right after starting it) must still reach cleanup(), not the default action.
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    threading.Thread(target=probe.loop, args=(stop,), daemon=True).start()
    LOG.info("serving /metrics on %s:%d", config.listen, config.port)
    try:
        server.serve_forever()
    finally:
        stop.set()
        probe.cleanup()
        LOG.info("stopped")


if __name__ == "__main__":
    main()
