#!/usr/bin/env python3
"""Send the alerting canary notification through cmd.cgi (homelabia#649).

It replaced send_alerting_canary.sh, which wrote to the command pipe (removed after the
homelabia#649 cutover soaked). It asks Nagios, as the CGI login --user, to send a custom
notification for <host>;alerting-canary. Nagios then notifies the canary contact, and the notify
scripts record each successful delivery for alerting_probe.py to read.

The login is the canary contact's own (nagios-config alerting-canary.cfg), so cmd.cgi accepts
this one command for this one service and refuses it everywhere else. cmd.cgi answers 200 even
when it refuses, so a send counts only if the reply says the command was submitted. Failing
here is fine: the probe sees no fresh delivery and reports it.

Usage: send_alerting_canary.py [-e SECONDS] [-d SECONDS] --nagios-url URL
           [--user NAME] [--password-file PATH] [--allow-http-host HOST[,HOST]] HOST
  -e SECONDS  keep running and send every SECONDS; without it, send once
  -d SECONDS  wait this long before the first send in -e mode (default 120, so Nagios is up
              after a boot)
"""

# pylint: disable=duplicate-code
from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading

import nagios_cgi

LOG = logging.getLogger("alerting-canary")
SERVICE = "alerting-canary"
COMMENT = "hourly canary"


def parse_args(argv=None) -> argparse.Namespace:
    """Read the command line; exits 2 on a bad one."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-e", "--every", type=float, default=None, help="send every SECONDS")
    parser.add_argument("-d", "--delay", type=float, default=120.0, help="wait before the first send in -e mode")
    parser.add_argument("--nagios-url", required=True, help="the CGI directory (https://.../nagios/cgi-bin/)")
    parser.add_argument("--user", default="canary", help="the CGI login (the canary contact's name)")
    parser.add_argument("--password-file", default="/run/secrets/nagios-canary-password")
    parser.add_argument("--allow-http-host", default="", help="comma-separated hosts allowed over plain http")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("host", help="the Nagios host that carries alerting-canary")
    args = parser.parse_args(argv)
    problem = nagios_cgi.url_problem(args.nagios_url, args.allow_http_host.split(","))
    if problem:
        parser.error(problem)
    return args


def send(args: argparse.Namespace) -> bool:
    """Send the canary once; log the outcome. True if Nagios accepted it."""
    try:
        login = nagios_cgi.read_login(args.user, args.password_file)
        cgi = nagios_cgi.NagiosCgi(args.nagios_url, login, args.allow_http_host.split(","), args.timeout)
        cgi.send_custom_service_notification(args.host, SERVICE, COMMENT)
    except nagios_cgi.CgiError as exc:
        LOG.error("ERROR: canary not sent for %s;%s: %s", args.host, SERVICE, exc)
        return False
    LOG.info("sent: SEND_CUSTOM_SVC_NOTIFICATION;%s;%s as %s", args.host, SERVICE, args.user)
    return True


def main(argv=None) -> int:
    """Send once (exit 0 or 1), or with -e every interval until TERM (exit 0)."""
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    args = parse_args(argv)
    if args.every is None:
        return 0 if send(args) else 1

    # Loop mode: a failed send is logged and retried at the next interval, never fatal.
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if not stop.wait(args.delay):
        while True:
            send(args)
            if stop.wait(args.every):
                break
    return 0


if __name__ == "__main__":
    sys.exit(main())
