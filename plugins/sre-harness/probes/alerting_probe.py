#!/usr/bin/env python3
"""Alerting canary probe for the sre-harness monitoring journey (ansible#385).

Runs on the prober host as an unprivileged service. Every interval it checks:

0. status   status.dat itself was written under max_status_age seconds ago
            (its info block's created=). Nagios rewrites it every few seconds, so
            an older file means a stalled status writer or a stale view of it,
            such as a bind mount of the file instead of its directory
            (homelabia#647). When this fails, check 1 is skipped: its last_check
            comes from the same stale file.
1. canary   the Nagios service <host>;alerting-canary has a last_check under
            max_check_age seconds old (read from status.dat). This shows the
            scheduler is alive and executing checks (journey steps 1 and 2).
2. slack    <record_dir>/slack.last is under max_delivery_age seconds old.
3. zulip    <record_dir>/zulip.last is under max_delivery_age seconds old.
            The notify scripts write these only when Slack or Zulip accepted
            the hourly canary notification (journey step 3).

Checks 0 and 1 read Nagios' status from one of two sources (--status-source):

  file  status.dat in a mounted Nagios var directory: created= and the service's last_check.
  http  statusjson.cgi as a read-only CGI login (homelabia#649): the reply's last_data_update
        stands for created=, and the service's last_check is the same field. The password is
        read from --nagios-password-file each cycle, so a rotated secret needs no restart.

probe_success is 1 only if every check passes. The result is served on /metrics as
probe_success and probe_duration_seconds; Alloy scrapes it as
job="sre-probe", target="alerting". Which check failed goes to the journal,
one line per failed cycle, never into a series.

If the last finished cycle is older than stale_after seconds, /metrics reports
0, so a wedged loop reads as failing and never serves a stale 1.
"""

# The /metrics server and argument boilerplate repeat nfs_probe.py on purpose: each probe is
# one file. The Nagios CGI client is the exception, shared with send_alerting_canary.py so the
# rules that protect its login (nagios_cgi.py) exist once.
# pylint: disable=duplicate-code
from __future__ import annotations

import argparse
import logging
import os
import signal
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import nagios_cgi

LOG = logging.getLogger("alerting-probe")
STATUS_SOURCES = ("file", "http")


# pylint: disable=too-many-instance-attributes
@dataclass
class Config:
    """Probe settings; the defaults match the approved plan (ansible#385)."""

    status_file: str = "/usr/local/nagios/var/status.dat"
    record_dir: str = "/usr/local/nagios/var/sre-canary"
    host: str = "prober"
    service: str = "alerting-canary"
    channels: str = "slack,zulip"
    max_check_age: float = 180.0
    max_status_age: float = 60.0
    max_delivery_age: float = 4500.0
    listen: str = "127.0.0.1"
    port: int = 9470
    interval: float = 60.0
    stale_after: float = 150.0
    status_source: str = "file"
    # The CGI directory, e.g. http://nagios.example:8080/nagios/cgi-bin/ (http source only).
    nagios_url: str = ""
    nagios_user: str = "sre-probe"
    nagios_password_file: str = "/run/secrets/nagios-probe-password"  # noqa: S105 - a path, not a password
    # Comma-separated hosts that may be reached over plain http (see nagios_cgi.url_problem).
    allow_http_host: str = ""
    cgi_timeout: float = 10.0


@dataclass
class CycleResult:
    """Outcome of one probe cycle: which checks failed, and why."""

    failures: list[str] = field(default_factory=list)
    duration: float = 0.0

    @property
    def ok(self) -> bool:
        """True when every check passed."""
        return not self.failures


@dataclass
class StatusRead:
    """What the probe needs from one read of status.dat; None where it is absent."""

    created: int | None = None
    last_check: int | None = None


def _epoch(value: str | None) -> int | None:
    return int(value) if value and value.isdigit() else None


def read_status(status_file: str, host: str, service: str) -> StatusRead:
    """Read the info block's created= and host;service's last_check from a Nagios status.dat."""
    result = StatusRead()
    block = ""
    fields: dict[str, str] = {}
    with open(status_file, encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            if line in ("info {", "servicestatus {"):
                block = line.split()[0]
                fields = {}
            elif block and line == "}":
                if block == "info":
                    result.created = _epoch(fields.get("created"))
                elif fields.get("host_name") == host and fields.get("service_description") == service:
                    result.last_check = _epoch(fields.get("last_check"))
                    return result
                block = ""
            elif block and "=" in line:
                key, _, value = line.partition("=")
                fields[key] = value
    return result


def service_last_check(status_file: str, host: str, service: str) -> int | None:
    """Return last_check for host;service from a Nagios status.dat, or None."""
    return read_status(status_file, host, service).last_check


def status_created(status_file: str) -> int | None:
    """Return when Nagios wrote status.dat (its info block's created=), or None."""
    return read_status(status_file, "", "").created


def read_epoch(path: str) -> int | None:
    """Return the epoch stored in a .last file, or None if missing or malformed."""
    try:
        with open(path, encoding="utf-8") as handle:
            value = handle.read().strip()
    except OSError:
        return None
    return int(value) if value.isdigit() else None


class AlertingProbe:
    """Runs the checks and keeps the last result for /metrics."""

    def __init__(self, config: Config, clock=time.time):
        self.config = config
        self.clock = clock
        self._state_lock = threading.Lock()
        self._last: CycleResult | None = None
        self._finished_at = 0.0

    def read_http_status(self) -> StatusRead | str:
        """The canary's status from statusjson.cgi, or a failure line."""
        cfg = self.config
        try:
            login = nagios_cgi.read_login(cfg.nagios_user, cfg.nagios_password_file)
            cgi = nagios_cgi.NagiosCgi(cfg.nagios_url, login, cfg.allow_http_host.split(","), cfg.cgi_timeout)
            status = cgi.service_status(cfg.host, cfg.service)
        except nagios_cgi.CgiError as exc:
            return f"canary: cannot read statusjson.cgi: {exc}"
        if not status.found:
            return f"canary: {cfg.host};{cfg.service} not in statusjson.cgi"
        if status.updated is None:
            return "status: no last_data_update from statusjson.cgi"
        return StatusRead(created=status.updated, last_check=status.last_check)

    def read_file_status(self) -> StatusRead | str:
        """The canary's status from status.dat, or a failure line."""
        try:
            status = read_status(self.config.status_file, self.config.host, self.config.service)
        except OSError as exc:
            return f"canary: cannot read {self.config.status_file}: {exc.strerror}"
        if status.created is None:
            return "status: no created= in status.dat"
        return status

    def check_canary(self, now: float) -> str | None:
        """Steps 1-2: Nagios' status is current and the canary check ran recently. None means pass."""
        http = self.config.status_source == "http"
        status = self.read_http_status() if http else self.read_file_status()
        if isinstance(status, str):
            return status
        source, verb = ("statusjson.cgi", "updated") if http else ("status.dat", "written")
        written = now - (status.created or 0)
        if written > self.config.max_status_age:
            return f"status: {source} last {verb} {written:.0f}s ago (max {self.config.max_status_age:.0f}s)"
        last = status.last_check
        if last is None:
            return f"canary: {self.config.host};{self.config.service} not in {source}"
        age = now - last
        if age > self.config.max_check_age:
            return f"canary: last check {age:.0f}s ago (max {self.config.max_check_age:.0f}s)"
        return None

    def check_delivery(self, channel: str, now: float) -> str | None:
        """Step 3: the hourly canary reached this channel recently. None means pass."""
        path = os.path.join(self.config.record_dir, f"{channel}.last")
        sent = read_epoch(path)
        if sent is None:
            return f"{channel}: no delivery recorded ({path})"
        age = now - sent
        if age > self.config.max_delivery_age:
            limit_min = self.config.max_delivery_age / 60
            return f"{channel}: last delivery {age / 60:.0f} min ago (max {limit_min:.0f} min)"
        return None

    def run_cycle(self) -> CycleResult:
        """Run every check; collect every failure."""
        start = time.monotonic()
        now = self.clock()
        checks = [self.check_canary(now)]
        for channel in [c.strip() for c in self.config.channels.split(",") if c.strip()]:
            checks.append(self.check_delivery(channel, now))
        return CycleResult([c for c in checks if c], time.monotonic() - start)

    def record(self, result: CycleResult) -> None:
        """Store a finished cycle and log it if it failed."""
        with self._state_lock:
            self._last = result
            self._finished_at = time.monotonic()
        if not result.ok:
            LOG.error("failed: %s", "; ".join(result.failures))

    def render(self) -> str | None:
        """Prometheus text for /metrics, or None before the first cycle."""
        with self._state_lock:
            last, finished = self._last, self._finished_at
        if last is None:
            return None
        fresh = (time.monotonic() - finished) <= self.config.stale_after
        success = 1 if (last.ok and fresh) else 0
        return (
            "# HELP probe_success Whether the alerting canary passed (0 if the result is stale).\n"
            "# TYPE probe_success gauge\n"
            f"probe_success {success}\n"
            "# HELP probe_duration_seconds Duration of the last finished probe cycle.\n"
            "# TYPE probe_duration_seconds gauge\n"
            f"probe_duration_seconds {last.duration:.3f}\n"
        )

    def loop(self, stop: threading.Event) -> None:
        """Run a cycle every interval until stop is set."""
        while not stop.is_set():
            result = self.run_cycle()
            self.record(result)
            stop.wait(max(0.0, self.config.interval - result.duration))


def make_handler(probe: AlertingProbe):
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
    config = Config(**vars(parser.parse_args(argv)))
    if config.status_source not in STATUS_SOURCES:
        parser.error(f"--status-source must be one of {', '.join(STATUS_SOURCES)}")
    if config.status_source == "http":
        problem = nagios_cgi.url_problem(config.nagios_url, config.allow_http_host.split(","))
        if not config.nagios_url or problem:
            parser.error(problem or "--status-source=http needs --nagios-url")
    return config


def main(argv=None) -> None:
    """Start the probe loop and the /metrics server (localhost unless --listen says otherwise)."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    config = parse_args(argv)
    probe = AlertingProbe(config)
    stop = threading.Event()
    server = ThreadingHTTPServer((config.listen, config.port), make_handler(probe))

    def on_signal(_signum, _frame):
        # server.shutdown() blocks until serve_forever returns, so it cannot run
        # on the thread that is inside serve_forever (this handler's thread).
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    threading.Thread(target=probe.loop, args=(stop,), daemon=True).start()
    LOG.info("serving /metrics on %s:%d", config.listen, config.port)
    try:
        server.serve_forever()
    finally:
        stop.set()
        LOG.info("stopped")


if __name__ == "__main__":
    main()
