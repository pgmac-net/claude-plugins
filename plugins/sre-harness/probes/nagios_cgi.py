"""A small client for the Nagios Core CGIs, shared by the alerting probe and canary (homelabia#649).

Reads go to statusjson.cgi and the canary's one command goes to cmd.cgi, both with HTTP basic
auth. Nagios decides what a login may do: the canary's login is the only contact of
alerting-canary, so cmd.cgi accepts its command for that service and refuses it for any other
(homelabia#621). Standard library only, like every probe.

Two rules keep the login safe:

- The password is read from a file (a compose secret), never from argv or the environment, and
  never put in a URL. A URL that carries credentials is refused.
- Plain http is refused unless the target host is loopback or named in allow_http_hosts. A site
  lists a host there only when the traffic cannot leave the machine, as for the Nagios container
  on the probes' own host. Anywhere else needs https.
"""

# The loopback test repeats scripts/alerts.py on purpose: the probe image ships only probes/,
# and alerts.py imports yaml and jsonschema, which the image does not have.
# pylint: disable=duplicate-code
from __future__ import annotations

import base64
import html
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass

# cmd.cgi answers 200 whether or not it ran the command; only this text means it did.
SUBMITTED = "successfully submitted"
# statusjson.cgi's type_code for a bad option value, which is how it reports an unknown service.
OPTION_VALUE_INVALID = 6


class CgiError(Exception):
    """A CGI request failed or Nagios refused it. The message says why, without the password."""


@dataclass(frozen=True)
class Login:
    """A CGI login. repr never shows the password."""

    user: str
    password: str

    def __repr__(self) -> str:
        return f"Login(user={self.user!r}, password=<hidden>)"


@dataclass
class ServiceStatus:
    """What the alerting probe needs from one statusjson.cgi read, in epoch seconds."""

    updated: int | None = None
    last_check: int | None = None
    found: bool = True


def read_login(user: str, password_file: str) -> Login:
    """Build a Login from a user name and a file holding only the password."""
    try:
        with open(password_file, encoding="utf-8") as handle:
            password = handle.read().rstrip("\r\n")
    except OSError as exc:
        raise CgiError(f"cannot read the password file {password_file}: {exc.strerror}") from exc
    if not user or not password:
        raise CgiError(f"empty CGI user or password ({password_file})")
    return Login(user, password)


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def url_problem(url: str, allow_http_hosts: Iterable[str] = ()) -> str | None:
    """Why url must not carry a CGI login, or None if it may."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return f"not an http(s) URL: {url}"
    if parts.username is not None or parts.password is not None:
        return "the Nagios URL must not carry credentials; use the password file"
    if parts.scheme == "https":
        return None
    host = parts.hostname.lower()
    allowed = {h.strip().lower() for h in allow_http_hosts if h.strip()}
    if _is_loopback(host) or host in allowed:
        return None
    return (
        f"refusing to send a Nagios login over plain http to {host}: use https, "
        "or list the host in --allow-http-host if the traffic stays on this machine"
    )


def _error_text(body: str) -> str:
    """The reason in a cmd.cgi refusal page, as plain text."""
    match = re.search(r"class=['\"]errorMessage['\"][^>]*>(.*?)</div>", body, re.IGNORECASE | re.DOTALL)
    text = match.group(1) if match else body
    text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    text = " ".join(text.split())
    return text[:200] or "empty reply"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: the login must reach only the URL url_problem approved.

    As scripts/no_redirect.py, which this image does not carry.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: PLR0913, PLR0917  pylint: disable=too-many-arguments,too-many-positional-arguments
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


Opener = Callable[..., object]
_OPEN: Opener = urllib.request.build_opener(_NoRedirect).open


class NagiosCgi:
    """statusjson.cgi reads and cmd.cgi commands for one Nagios, as one login."""

    def __init__(
        self,
        base_url: str,
        login: Login,
        allow_http_hosts: Iterable[str] = (),
        timeout: float = 10.0,
        opener: Opener = _OPEN,
    ):
        problem = url_problem(base_url, allow_http_hosts)
        if problem:
            raise CgiError(problem)
        self.base_url = base_url.rstrip("/") + "/"
        self.login = login
        self.timeout = timeout
        self._open = opener

    def _request(self, cgi: str, query: dict[str, str] | None = None, form: dict[str, str] | None = None) -> str:
        url = self.base_url + cgi
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        # The scheme is http or https: __init__ refused anything else (url_problem).
        request = urllib.request.Request(url, data=data)  # noqa: S310
        token = base64.b64encode(f"{self.login.user}:{self.login.password}".encode()).decode()
        # Unredirected, and redirects are refused (_NoRedirect): a 3xx must never carry the
        # login to another host or scheme, past url_problem.
        request.add_unredirected_header("Authorization", f"Basic {token}")
        try:
            with self._open(request, timeout=self.timeout) as response:  # type: ignore[attr-defined]
                return response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            reason = "login refused" if exc.code == 401 else exc.reason
            raise CgiError(f"{cgi}: HTTP {exc.code} ({reason})") from exc
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise CgiError(f"{cgi}: {reason}") from exc

    def service_status(self, host: str, service: str) -> ServiceStatus:
        """When Nagios last updated its status data, and host;service's last check.

        found is False if Nagios does not know the service; that reply carries no update time.
        Both values come from one request, so they describe the same moment. statusjson.cgi
        reports milliseconds.
        """
        body = self._request("statusjson.cgi", {"query": "service", "hostname": host, "servicedescription": service})
        try:
            reply = json.loads(body)
            result = reply["result"]
        except (ValueError, KeyError, TypeError) as exc:
            raise CgiError("statusjson.cgi: reply is not statusjson") from exc
        code = result.get("type_code")
        if code == OPTION_VALUE_INVALID and "could not be found" in str(result.get("message", "")):
            return ServiceStatus(updated=_seconds(result.get("last_data_update")), found=False)
        if code != 0:
            reason = f"{result.get('type_text', 'error')}: {result.get('message', '')}".rstrip(": ")
            raise CgiError(f"statusjson.cgi: {reason}")
        svc = (reply.get("data") or {}).get("service") or {}
        updated = _seconds(result.get("last_data_update"))
        return ServiceStatus(updated=updated, last_check=_seconds(svc.get("last_check")))

    def send_custom_service_notification(self, host: str, service: str, comment: str) -> None:
        """Ask Nagios to send a custom notification for host;service (cmd.cgi command 160)."""
        form = {
            "cmd_typ": "160",
            "cmd_mod": "2",
            "host": host,
            "service": service,
            # With lock_author_names Nagios uses the login name whatever is sent here.
            "com_author": self.login.user,
            "com_data": comment,
            "btnSubmit": "Commit",
        }
        body = self._request("cmd.cgi", form=form)
        if SUBMITTED not in body:
            raise CgiError(f"cmd.cgi refused the command: {_error_text(body)}")


def _seconds(value) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value) // 1000
