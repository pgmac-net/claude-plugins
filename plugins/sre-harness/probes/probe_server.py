"""What the probes share: the HTTP answers Alloy scrapes, the start and stop, and the options.

Not a probe. Standard library only, like the probes, and imported from beside them, so a probe
still runs by hand (`python3 nfs_probe.py --help`). What a probe checks stays in its own file.
"""

from __future__ import annotations

import argparse
import logging
import signal
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

METRICS_TYPE = "text/plain; version=0.0.4"


class Handler(BaseHTTPRequestHandler):
    """Answers with text or a bare status, and logs no requests."""

    def send_text(self, code: int, body: str, content_type: str = METRICS_TYPE) -> None:
        """A whole answer."""
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_status(self, code: int) -> None:
        """An answer with no body."""
        self.send_response(code)
        self.end_headers()

    def log_message(self, format, *args):  # pylint: disable=redefined-builtin
        """Silence per-request logging: the journal carries probe failures only."""


def metrics_handler(render: Callable[[], str | None]) -> type[Handler]:
    """A handler that serves /metrics only: render()'s text, or 503 while it has none yet."""

    class Metrics(Handler):
        """Serves /metrics only."""

        def do_GET(self):  # pylint: disable=invalid-name
            """Answer GET /metrics; 503 before the first cycle has finished."""
            if self.path != "/metrics":
                self.send_status(404)
                return
            body = render()
            if body is None:
                self.send_status(503)
                return
            self.send_text(200, body)

    return Metrics


class LastCycle:
    """A probe's last finished cycle: kept by the loop's thread, read by the server's."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._kept: tuple[bool, float, float] | None = None

    def keep(self, ok: bool, duration: float) -> None:
        """Store a cycle that has just finished."""
        with self._lock:
            self._kept = (ok, duration, time.monotonic())

    def render(self, about: str, stale_after: float) -> str | None:
        """Prometheus text, or None before the first cycle. An old result reads as failing, never as a stale 1."""
        with self._lock:
            kept = self._kept
        if kept is None:
            return None
        ok, duration, finished = kept
        fresh = (time.monotonic() - finished) <= stale_after
        return (
            f"# HELP probe_success {about}\n"
            "# TYPE probe_success gauge\n"
            f"probe_success {1 if ok and fresh else 0}\n"
            "# HELP probe_duration_seconds Duration of the last finished probe cycle.\n"
            "# TYPE probe_duration_seconds gauge\n"
            f"probe_duration_seconds {duration:.3f}\n"
        )


def config_parser(doc: str, defaults: object) -> argparse.ArgumentParser:
    """A parser named by the module's docstring, with one --option per field of the probe's Config."""
    parser = argparse.ArgumentParser(description=doc.splitlines()[0])
    for name, value in vars(defaults).items():
        parser.add_argument(f"--{name.replace('_', '-')}", type=type(value), default=value)
    return parser


def serve(
    server: ThreadingHTTPServer,
    loop: Callable[[threading.Event], None],
    log: logging.Logger,
    path: str,
    cleanup: Callable[[], None] | None = None,
) -> None:
    """Run the probe's loop beside its server until SIGTERM or SIGINT, then clean up."""
    stop = threading.Event()

    def on_signal(_signum, _frame):
        # server.shutdown() blocks until serve_forever returns, so it cannot run on
        # the thread that is inside serve_forever (this signal handler's thread).
        threading.Thread(target=server.shutdown, daemon=True).start()

    # Handlers first: a SIGTERM that arrives during startup (a deploy restarts the
    # service right after starting it) must still reach cleanup, not the default action.
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    threading.Thread(target=loop, args=(stop,), daemon=True).start()
    log.info("serving %s on %s:%d", path, *server.server_address[:2])
    try:
        server.serve_forever()
    finally:
        stop.set()
        if cleanup is not None:
            cleanup()
        log.info("stopped")
