#!/usr/bin/env python3
"""VM write probe for the sre-harness virtualisation-host journey (ansible#391).

Runs on a prober host, a separate physical host from the hypervisor, as an unprivileged user
service. It is scrape-triggered, like the blackbox exporter: each
``GET /probe?target=<guest>`` runs one probe against that guest and answers
with ``probe_success`` and ``probe_duration_seconds``. Alloy scrapes one target
per guest, in parallel, so a stalled guest cannot delay the others.

One probe: SSH to the guest as the probe user with the probe key, against a
probe-only known-hosts file, sending a fresh random token. The guest's
authorized_keys forces ``sre-vm-write-probe``, which writes 4 KiB holding the
token with fsync, reads it back and deletes it. The probe succeeds only if SSH
exits 0 within the deadline and the reply is exactly ``OK <token>``.

Only guests named on the command line can be probed; any other target is
refused, so the endpoint cannot be used to reach other hosts. A failed probe
logs one journal line with the reason; the reason is not shipped as a series.
"""

from __future__ import annotations

import argparse
import logging
import secrets
import subprocess
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LOG = logging.getLogger("vm-write-probe")


# pylint: disable=too-many-instance-attributes
@dataclass
class Config:
    """Probe settings; the defaults match the approved plan (ansible#391)."""

    guests: dict[str, str] = field(default_factory=dict)
    user: str = "sre-probe"
    key: str = ""
    known_hosts: str = ""
    deadline: float = 10.0
    connect_timeout: int = 5
    listen: str = "127.0.0.1"
    port: int = 9471


@dataclass
class ProbeResult:
    """Outcome of one probe."""

    ok: bool
    detail: str
    duration: float


def ssh_command(cfg: Config, host: str, token: str) -> list[str]:
    """The ssh command line for one probe.

    ``-F /dev/null`` keeps the user's own ssh config out; the known-hosts file
    holds only the guests' pinned host keys, so an unknown or changed key fails.
    """
    return [
        "ssh",
        "-F",
        "/dev/null",
        "-i",
        cfg.key,
        "-l",
        cfg.user,
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={cfg.known_hosts}",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        f"ConnectTimeout={cfg.connect_timeout}",
        "-o",
        "ServerAliveInterval=2",
        "-o",
        "ServerAliveCountMax=2",
        "-o",
        "LogLevel=ERROR",
        "-T",
        host,
        token,
    ]


def first_line(text: str) -> str:
    """The first non-empty line of text, trimmed, for the journal."""
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:200]
    return ""


def run_probe(cfg: Config, host: str, runner=subprocess.run) -> ProbeResult:
    """Probe one guest. Never raises; every failure is a failed result."""
    token = secrets.token_hex(16)
    start = time.monotonic()
    try:
        proc = runner(
            ssh_command(cfg, host, token),
            capture_output=True,
            text=True,
            timeout=cfg.deadline,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return ProbeResult(False, f"no answer within {cfg.deadline:g}s", time.monotonic() - start)
    except OSError as exc:
        return ProbeResult(False, f"cannot run ssh: {exc}", time.monotonic() - start)
    duration = time.monotonic() - start
    reply = proc.stdout.strip()
    if proc.returncode != 0:
        reason = first_line(proc.stdout) or first_line(proc.stderr) or "no output"
        return ProbeResult(False, f"exit {proc.returncode}: {reason}", duration)
    if reply != f"OK {token}":
        return ProbeResult(False, f"unexpected reply: {first_line(reply) or 'empty'}", duration)
    return ProbeResult(True, "ok", duration)


def render(result: ProbeResult) -> str:
    """Prometheus text for one probe."""
    return (
        "# HELP probe_success Whether the guest wrote, fsynced and read back its probe file.\n"
        "# TYPE probe_success gauge\n"
        f"probe_success {1 if result.ok else 0}\n"
        "# HELP probe_duration_seconds How long the probe took.\n"
        "# TYPE probe_duration_seconds gauge\n"
        f"probe_duration_seconds {result.duration:.6f}\n"
    )


def make_handler(cfg: Config, runner=subprocess.run):
    """HTTP handler class bound to cfg."""

    class Handler(BaseHTTPRequestHandler):
        """Serves /probe?target=<guest> and /healthz."""

        def do_GET(self):  # pylint: disable=invalid-name
            """Run one probe, or refuse."""
            url = urlparse(self.path)
            if url.path == "/healthz":
                self._send(200, "ok\n")
                return
            if url.path != "/probe":
                self._send(404, "not found\n")
                return
            targets = parse_qs(url.query).get("target", [])
            if len(targets) != 1 or targets[0] not in cfg.guests:
                self._send(400, "unknown target\n")
                return
            name = targets[0]
            result = run_probe(cfg, cfg.guests[name], runner)
            if not result.ok:
                LOG.warning("%s: %s", name, result.detail)
            self._send(200, render(result), "text/plain; version=0.0.4")

        def _send(self, code: int, body: str, ctype: str = "text/plain") -> None:
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format, *args):  # pylint: disable=redefined-builtin
            """Keep access logs out of the journal."""

    return Handler


def parse_guest(value: str) -> tuple[str, str]:
    """Parse NAME=HOST for --guest."""
    name, sep, host = value.partition("=")
    if not sep or not name or not host:
        raise argparse.ArgumentTypeError(f"expected NAME=HOST, got {value!r}")
    return name, host


def parse_args(argv: list[str] | None = None) -> Config:
    """Command line to Config."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--guest", action="append", type=parse_guest, required=True)
    parser.add_argument("--user", default="sre-probe")
    parser.add_argument("--key", required=True)
    parser.add_argument("--known-hosts", required=True)
    parser.add_argument("--deadline", type=float, default=10.0)
    parser.add_argument("--connect-timeout", type=int, default=5)
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9471)
    args = parser.parse_args(argv)
    return Config(
        guests=dict(args.guest),
        user=args.user,
        key=args.key,
        known_hosts=args.known_hosts,
        deadline=args.deadline,
        connect_timeout=args.connect_timeout,
        listen=args.listen,
        port=args.port,
    )


def main(argv: list[str] | None = None) -> None:
    """Serve until stopped."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    cfg = parse_args(argv)
    server = ThreadingHTTPServer((cfg.listen, cfg.port), make_handler(cfg))
    server.daemon_threads = True
    LOG.info("probing %s on %s:%d", ", ".join(sorted(cfg.guests)), cfg.listen, cfg.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
