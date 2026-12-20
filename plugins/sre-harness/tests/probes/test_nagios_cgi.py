"""Tests for probes/nagios_cgi.py (homelabia#649).

Run: uv run --with pytest pytest tests/probes/test_nagios_cgi.py
"""

# pylint: disable=missing-function-docstring,redefined-outer-name
import importlib.util
import socket
import sys
from pathlib import Path

import pytest

PROBES = Path(__file__).resolve().parents[2] / "probes"
sys.path.insert(0, str(PROBES))
SPEC = importlib.util.spec_from_file_location("nagios_cgi", PROBES / "nagios_cgi.py")
nagios_cgi = importlib.util.module_from_spec(SPEC)
sys.modules["nagios_cgi"] = nagios_cgi
SPEC.loader.exec_module(nagios_cgi)  # type: ignore[union-attr]

NOW = 1795400000


def client(nagios, user="sre-probe", phrase="probe-pw"):
    return nagios_cgi.NagiosCgi(nagios.url, nagios_cgi.Login(user, phrase))


@pytest.mark.parametrize(
    "url",
    [
        "https://nagios.example/nagios/cgi-bin/",
        "http://127.0.0.1:8080/cgi-bin/",
        "http://localhost/cgi-bin/",
        "http://[::1]:8080/cgi-bin/",
    ],
)
def test_https_and_loopback_urls_are_allowed(url):
    assert nagios_cgi.url_problem(url) is None


def test_plain_http_off_host_is_refused():
    problem = nagios_cgi.url_problem("http://nagios.example:8080/nagios/cgi-bin/")
    assert problem.startswith("refusing to send a Nagios login over plain http to nagios.example")


def test_plain_http_to_a_listed_host_is_allowed_case_insensitively():
    url = "http://Nagios.Example:8080/nagios/cgi-bin/"
    assert nagios_cgi.url_problem(url, ["other.example", " nagios.example "]) is None
    assert nagios_cgi.url_problem(url, [""]) is not None


@pytest.mark.parametrize("url", ["https://u:p@nagios.example/", "https://u@nagios.example/"])  # identifier-allow
def test_a_url_carrying_credentials_is_refused_even_over_https(url):
    assert "must not carry credentials" in nagios_cgi.url_problem(url)


@pytest.mark.parametrize("url", ["ftp://nagios.example/", "nagios.example/cgi-bin", ""])
def test_a_non_http_url_is_refused(url):
    assert nagios_cgi.url_problem(url).startswith("not an http(s) URL")


def test_the_client_refuses_a_bad_url_before_sending_anything():
    with pytest.raises(nagios_cgi.CgiError, match="plain http"):
        nagios_cgi.NagiosCgi("http://nagios.example/", nagios_cgi.Login("u", "p"))


def test_read_login_strips_the_trailing_newline(tmp_path):
    path = tmp_path / "pw"
    path.write_text("s3cret\n")
    assert nagios_cgi.read_login("sre-probe", str(path)) == nagios_cgi.Login("sre-probe", "s3cret")


def test_read_login_reports_a_missing_or_empty_file(tmp_path):
    with pytest.raises(nagios_cgi.CgiError, match="cannot read the password file"):
        nagios_cgi.read_login("sre-probe", str(tmp_path / "missing"))
    empty = tmp_path / "empty"
    empty.write_text("\n")
    with pytest.raises(nagios_cgi.CgiError, match="empty CGI user or password"):
        nagios_cgi.read_login("sre-probe", str(empty))


def test_login_repr_hides_the_password():
    assert "s3cret" not in repr(nagios_cgi.Login("sre-probe", "s3cret"))


def test_service_status_is_in_seconds(nagios):
    status = client(nagios).service_status("prober", "alerting-canary")
    assert status == nagios_cgi.ServiceStatus(updated=NOW - 10, last_check=NOW - 30, found=True)


def test_an_unknown_service_is_not_found_rather_than_an_error(nagios):
    status = client(nagios).service_status("prober", "not-there")
    assert not status.found
    assert status.last_check is None


def test_a_wrong_password_is_reported_without_the_password(nagios):
    with pytest.raises(nagios_cgi.CgiError) as err:
        client(nagios, phrase="wrong-pw").service_status("prober", "alerting-canary")
    assert str(err.value) == "statusjson.cgi: HTTP 401 (login refused)"
    assert "wrong-pw" not in str(err.value)


def test_any_other_statusjson_error_is_raised(nagios, monkeypatch):
    def reply(_host, _service):
        return {"result": {"type_code": 2, "type_text": "Not Authorized", "message": "nope"}}

    monkeypatch.setattr(nagios, "status_reply", reply)
    with pytest.raises(nagios_cgi.CgiError, match="statusjson.cgi: Not Authorized: nope"):
        client(nagios).service_status("prober", "alerting-canary")


def test_a_reply_that_is_not_statusjson_is_an_error(nagios, monkeypatch):
    monkeypatch.setattr(nagios, "status_reply", lambda _h, _s: ["not", "statusjson"])
    with pytest.raises(nagios_cgi.CgiError, match="not statusjson"):
        client(nagios).service_status("prober", "alerting-canary")


def test_an_unreachable_nagios_is_an_error():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    cgi = nagios_cgi.NagiosCgi(f"http://127.0.0.1:{port}/", nagios_cgi.Login("u", "p"), timeout=2)
    with pytest.raises(nagios_cgi.CgiError, match="statusjson.cgi: "):
        cgi.service_status("prober", "alerting-canary")


@pytest.mark.parametrize("call", ["read", "command"])
def test_a_redirect_is_refused_and_the_login_never_reaches_its_target(nagios, elsewhere, call):
    # urllib would otherwise follow a 3xx and copy the Authorization header to wherever it
    # points, over any scheme, past url_problem.
    nagios.redirect_to = elsewhere.url.split("/nagios/", maxsplit=1)[0]
    cgi = client(nagios, "canary", "canary-pw")
    with pytest.raises(nagios_cgi.CgiError, match=r"HTTP 302 \(redirect refused\)"):
        if call == "read":
            cgi.service_status("prober", "alerting-canary")
        else:
            cgi.send_custom_service_notification("prober", "alerting-canary", "x")
    assert len(nagios.hits) == 1
    assert nagios.hits[0][2] is not None  # the configured host did get the login
    assert not elsewhere.hits


def test_the_canary_command_is_submitted(nagios):
    client(nagios, "canary", "canary-pw").send_custom_service_notification("prober", "alerting-canary", "hourly canary")
    assert len(nagios.commands) == 1
    sent = nagios.commands[0]
    assert (sent["user"], sent["cmd_typ"], sent["cmd_mod"]) == ("canary", "160", "2")
    assert (sent["host"], sent["service"], sent["com_data"]) == ("prober", "alerting-canary", "hourly canary")


def test_a_refused_command_raises_with_nagios_reason(nagios):
    # cmd.cgi answers 200 when it refuses; only its text tells (homelabia#621).
    with pytest.raises(nagios_cgi.CgiError) as err:
        client(nagios, "canary", "canary-pw").send_custom_service_notification("prober", "other-svc", "x")
    assert str(err.value) == (
        "cmd.cgi refused the command: Sorry, but you are not authorized to commit the specified command."
    )


def test_a_refused_login_on_cmd_cgi_is_an_error(nagios):
    with pytest.raises(nagios_cgi.CgiError, match=r"cmd.cgi: HTTP 401 \(login refused\)"):
        client(nagios, "canary", "nope").send_custom_service_notification("prober", "alerting-canary", "x")
    assert not nagios.commands
