"""Tests for probes/healthcheck.py (homelabia#504): liveness is "the server answered"."""

import importlib.util
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "probes" / "healthcheck.py"
SPEC = importlib.util.spec_from_file_location("healthcheck", SCRIPT)
healthcheck = importlib.util.module_from_spec(SPEC)
sys.modules["healthcheck"] = healthcheck
SPEC.loader.exec_module(healthcheck)  # type: ignore[union-attr]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802  pylint: disable=invalid-name
        self.send_response(503 if self.path == "/metrics" else 200)
        self.end_headers()

    def log_message(self, *_args):
        pass


@pytest.fixture(name="base")
def fixture_base():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_a_failing_probe_result_is_still_alive(base):
    # 503 is a probe reporting a failure: SLO data, never a reason to restart the container.
    assert healthcheck.main(["healthcheck.py", f"{base}/metrics"]) == 0
    assert healthcheck.main(["healthcheck.py", f"{base}/healthz"]) == 0


def test_no_server_is_unhealthy():
    assert healthcheck.main(["healthcheck.py", f"http://127.0.0.1:{free_port()}/metrics"]) == 1


def test_only_http_urls():
    assert healthcheck.alive("file:///etc/passwd") is False


def test_usage():
    assert healthcheck.main(["healthcheck.py"]) == 2
