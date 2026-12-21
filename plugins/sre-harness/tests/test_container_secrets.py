"""The gateway container's secrets (ADR 0036): denied to the agent, and never sent through a proxy."""

from __future__ import annotations

import http.server
import threading
from pathlib import Path

import alerts
import chat_policy
import pytest
import share
import sre_common


@pytest.mark.parametrize("folder", ["/run/secrets", "/var/run/secrets"])
def test_the_compose_secrets_dir_is_denied(folder):
    deny = chat_policy.default_deny(Path("/p"))
    assert f"Read(/{folder}/**)" in deny
    assert f"Edit(/{folder}/**)" in deny
    assert share.denied(Path(folder) / "github-token")


def test_the_minted_github_token_is_denied():
    assert share.denied(Path("/run/sre-github/token"))
    assert share.denied(Path("/run/sre-github/token.json"))
    assert "Read(//run/sre-github/**)" in chat_policy.default_deny(Path("/p"))


def test_a_secrets_dir_named_in_the_environment_is_denied(monkeypatch):
    monkeypatch.setenv(chat_policy.SECRETS_DIR_ENV, "/srv/sre/secrets/")
    deny = chat_policy.default_deny(Path("/p"))
    assert "Read(//srv/sre/secrets/**)" in deny
    assert "Edit(//srv/sre/secrets/**)" in deny


def test_the_secrets_dir_rule_is_not_doubled_or_relative(monkeypatch):
    monkeypatch.setenv(chat_policy.SECRETS_DIR_ENV, "/run/secrets")
    deny = chat_policy.default_deny(Path("/p"))
    assert deny.count("Read(//run/secrets/**)") == 1
    monkeypatch.setenv(chat_policy.SECRETS_DIR_ENV, "relative/secrets")
    assert not any("relative/secrets" in rule for rule in chat_policy.default_deny(Path("/p")))


class _Proxy(http.server.BaseHTTPRequestHandler):
    hits: list[str] = []

    def do_GET(self):  # noqa: N802  pylint: disable=invalid-name
        _Proxy.hits.append(self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"result": {"type_code": 0}, "data": {}}')

    def log_message(self, *_args):  # pylint: disable=arguments-differ
        pass


def test_an_environment_proxy_never_carries_the_login(monkeypatch):
    """A listed host over http goes direct or not at all: an http_proxy must not see the login."""
    proxy = http.server.HTTPServer(("127.0.0.1", 0), _Proxy)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    _Proxy.hits.clear()
    try:
        address = f"http://127.0.0.1:{proxy.server_address[1]}"
        for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
            monkeypatch.setenv(name, address)
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        url = "http://nagios.invalid:8080/cgi-bin/statusjson.cgi"
        with pytest.raises(sre_common.SiteError, match="could not be read"):
            alerts.fetch(url, "hostlist", ("u", "p"), timeout=5, allow_http=["nagios.invalid"])
    finally:
        proxy.shutdown()
        proxy.server_close()
    assert not _Proxy.hits
