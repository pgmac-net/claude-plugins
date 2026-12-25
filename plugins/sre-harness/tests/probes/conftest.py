"""Shared fixtures for the probe tests: a fake Nagios CGI server (homelabia#649).

The `nagios` fixture serves statusjson.cgi and cmd.cgi on loopback for the alerting probe, the
canary sender and nagios_cgi tests. It answers statusjson.cgi service queries and cmd.cgi
command 160 the way Nagios Core 4.5 does (checked against a real one in homelabia#621):

- no login, or a wrong one: HTTP 401;
- an unknown service: type_code 6, "... could not be found.", and no last_data_update;
- cmd.cgi: HTTP 200 either way; only an allowed (login, host, service) gets the
  "successfully submitted" page, anything else an errorMessage page.

Times are kept in epoch seconds and served in milliseconds, as statusjson.cgi does.
"""

from __future__ import annotations

import base64
import json
import sys
import threading
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

# The probes import their shared modules from beside them, as they do in the image.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "probes"))

# The probe tests' fixed clock; test_alerting_probe.py and test_nagios_cgi.py use the same value.
NOW = 1795400000

SUBMITTED_PAGE = (
    "<html><body><div class='infoMessage'>Your command request was successfully submitted to Nagios "
    "for processing.<br><br>Note: It may take a while before the command is actually processed."
    "</div></body></html>"
)
REFUSED_PAGE = (
    "<html><body><DIV CLASS='errorMessage'>Sorry, but you are not authorized to commit the "
    "specified command.</DIV><DIV CLASS='errorDescription'>Read the section of the documentation "
    "that deals with authentication and authorization in the CGIs for more information.</DIV>"
    "</body></html>"
)


# pylint: disable=too-many-instance-attributes
@dataclass
class FakeNagios:
    """State behind the fake: logins, services, what cmd.cgi allows, and what it was asked."""

    users: dict[str, str] = field(default_factory=lambda: {"sre-probe": "probe-pw", "canary": "canary-pw"})
    updated: int = 0
    services: dict[tuple[str, str], int] = field(default_factory=dict)
    allowed_commands: set[tuple[str, str, str]] = field(
        default_factory=lambda: {("canary", "prober", "alerting-canary")}
    )
    commands: list[dict[str, str]] = field(default_factory=list)
    # When set, every request is answered 302 to this base URL (plus the request path).
    redirect_to: str | None = None
    # Every request received, as (method, path, the Authorization header or None).
    hits: list[tuple[str, str, str | None]] = field(default_factory=list)
    server: ThreadingHTTPServer | None = None

    @property
    def url(self) -> str:
        """The CGI directory URL, on loopback."""
        assert self.server is not None
        return f"http://127.0.0.1:{self.server.server_address[1]}/nagios/cgi-bin/"

    def start(self) -> FakeNagios:
        """Serve on an ephemeral loopback port in a daemon thread."""
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(self))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        """Shut the server down."""
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()

    def login(self, header: str | None) -> str | None:
        """The user a Basic Authorization header proves, or None."""
        if not header or not header.startswith("Basic "):
            return None
        user, _, password = base64.b64decode(header[6:]).decode().partition(":")
        return user if self.users.get(user) == password else None

    def status_reply(self, host: str, service: str) -> dict:
        """statusjson.cgi's reply to query=service."""
        result: dict = {"cgi": "statusjson.cgi", "query": "service", "query_status": "released"}
        last_check = self.services.get((host, service))
        if last_check is None:
            result.update(
                type_code=6,
                type_text="Option Value Invalid",
                message=f"The service '{service}' on host '{host}' could not be found.",
            )
            return {"format_version": 0, "result": result, "data": {"options": {}}}
        result.update(type_code=0, type_text="Success", message="", last_data_update=self.updated * 1000)
        service_data = {"host_name": host, "description": service, "last_check": last_check * 1000}
        return {"format_version": 0, "result": result, "data": {"service": service_data}}


def _handler(fake: FakeNagios):
    class Handler(BaseHTTPRequestHandler):
        """statusjson.cgi on GET, cmd.cgi on POST, both behind basic auth."""

        def _send(self, code: int, body: str, content_type: str) -> None:
            # Its own copy on purpose: a fake Nagios must not share the probes' server code.
            # pylint: disable=duplicate-code
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if code == 401:
                self.send_header("WWW-Authenticate", 'Basic realm="Nagios Access"')
            self.end_headers()
            self.wfile.write(data)

        def _redirected(self, method: str) -> bool:
            """Record the request; answer 302 instead if the fake is set to redirect."""
            fake.hits.append((method, self.path, self.headers.get("Authorization")))
            if fake.redirect_to is None:
                return False
            self.send_response(302)
            self.send_header("Location", fake.redirect_to.rstrip("/") + self.path)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return True

        def do_GET(self):  # pylint: disable=invalid-name
            """statusjson.cgi query=service."""
            if self._redirected("GET"):
                return
            if fake.login(self.headers.get("Authorization")) is None:
                self._send(401, "Unauthorized", "text/html")
                return
            parts = urllib.parse.urlsplit(self.path)
            if not parts.path.endswith("/statusjson.cgi"):
                self._send(404, "Not Found", "text/html")
                return
            query = dict(urllib.parse.parse_qsl(parts.query))
            reply = fake.status_reply(query.get("hostname", ""), query.get("servicedescription", ""))
            self._send(200, json.dumps(reply), "application/json")

        def do_POST(self):  # pylint: disable=invalid-name
            """cmd.cgi command 160."""
            if self._redirected("POST"):
                return
            user = fake.login(self.headers.get("Authorization"))
            if user is None:
                self._send(401, "Unauthorized", "text/html")
                return
            length = int(self.headers.get("Content-Length", "0"))
            form = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode()))
            fake.commands.append({"user": user, **form})
            allowed = (user, form.get("host", ""), form.get("service", "")) in fake.allowed_commands
            ok = allowed and form.get("cmd_typ") == "160" and form.get("cmd_mod") == "2"
            self._send(200, SUBMITTED_PAGE if ok else REFUSED_PAGE, "text/html")

        def log_message(self, *_args):
            """Silence per-request logging."""

    return Handler


@pytest.fixture
def nagios():
    """A running FakeNagios: status updated 10 s ago, prober;alerting-canary checked 30 s ago."""
    server = FakeNagios(updated=NOW - 10, services={("prober", "alerting-canary"): NOW - 30}).start()
    yield server
    server.stop()


@pytest.fixture
def elsewhere():
    """A second running FakeNagios: somewhere a redirect could point the login."""
    server = FakeNagios().start()
    yield server
    server.stop()
