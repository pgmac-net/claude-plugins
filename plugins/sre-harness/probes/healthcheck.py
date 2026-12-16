#!/usr/bin/env python3
"""Container liveness check for the probe stack (homelabia#504).

Exits 0 if the probe's HTTP server answers the URL at all, whatever the status:
a probe that reports a failure (503, probe_success 0) is working as designed, and
its result is SLO data, not a reason to restart it. Only a server that does not
answer (refused, reset, timed out) is unhealthy.

Usage: healthcheck.py URL
"""

from __future__ import annotations

import sys
import urllib.error
import urllib.request


def alive(url: str, timeout: float = 5.0) -> bool:
    """True if an HTTP response of any status comes back from url."""
    if not url.startswith("http://"):
        return False
    try:
        with urllib.request.urlopen(url, timeout=timeout):  # noqa: S310 - http only, checked above
            return True
    except urllib.error.HTTPError:
        return True
    except (urllib.error.URLError, OSError):
        return False


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: healthcheck.py URL", file=sys.stderr)
        return 2
    return 0 if alive(argv[1]) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
