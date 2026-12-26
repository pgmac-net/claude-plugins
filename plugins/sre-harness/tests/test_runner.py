"""Unattended triage, script side: alert qualification, the private record and its promotion, the triage policy."""

from __future__ import annotations

import http.server
import json
import shutil
import subprocess
import threading

import alerts
import audit
import audit_hook
import chat_policy
import incident
import pytest
import sre_common
import timeline
import validate_site
import yaml
from test_incident import FakeGh

NOW = 1_800_000_000
RUNNER = {
    "enabled": False,
    "source": "alerts",
    "tracker_repo": "catalog",
    "user_env": "NAGIOS_USER",
    "password_env": "NAGIOS_PASSWORD",
}


def service(name: str, tier: int, depends: list[str]) -> dict:
    return {
        "apiVersion": "backstage.io/v1alpha1",
        "kind": "Component",
        "metadata": {"name": name},
        "spec": {
            "type": "service",
            "lifecycle": "production",
            "owner": "user:example-owner",
            "dependsOn": depends,
            "sre": {"tier": tier, "purpose": "p", "pattern": "example-pattern"},
        },
    }


def monitored(name: str, host: str) -> dict:
    return {
        "apiVersion": "backstage.io/v1alpha1",
        "kind": "Resource",
        "metadata": {"name": name, "annotations": {"sre-harness/generated-by": "checks"}},
        "spec": {
            "type": "monitored-host",
            "owner": "user:example-owner",
            "sre": {"monitoring": {"source": "checks", "host": host, "checks": []}},
        },
    }


@pytest.fixture
def runner_site(edit_site):
    site = edit_site(lambda doc: doc.update({"runner": dict(RUNNER)}))
    catalog = site / "catalog"
    (catalog / "generated" / "checks").mkdir(parents=True)
    for name, host in (("monitored-web", "web01"), ("monitored-lab", "lab01")):
        (catalog / "generated" / "checks" / f"{name}.yaml").write_text(yaml.safe_dump(monitored(name, host)))
    (catalog / "services" / "shop.yaml").write_text(yaml.safe_dump(service("shop", 1, ["resource:monitored-web"])))
    toy = service("toy", 3, ["resource:monitored-lab"])
    # Hand-written services list checks as notes; the index must not mistake them for a monitored host.
    toy["spec"]["sre"]["monitoring"] = ["lab01: Disk"]
    (catalog / "services" / "toy.yaml").write_text(yaml.safe_dump(toy))
    return site


def status(code: int, since_s: int, **extra) -> dict:
    return {
        "status": code,
        "state_type": 1,
        "problem_has_been_acknowledged": False,
        "scheduled_downtime_depth": 0,
        "notifications_enabled": True,
        "last_state_change": since_s * 1000,
        "plugin_output": "CRITICAL - connection refused",
        **extra,
    }


class TestParse:
    def test_only_unhandled_hard_problems(self):
        services = {
            "servicelist": {
                "web01": {
                    "HTTP": status(16, NOW - 600),
                    "Soft": status(16, NOW - 600, state_type=0),
                    "Acked": status(16, NOW - 600, problem_has_been_acknowledged=True),
                    "Down": status(16, NOW - 600, scheduled_downtime_depth=1),
                    "Muted": status(4, NOW - 600, notifications_enabled=False),
                    "Fine": status(2, NOW - 600),
                }
            }
        }
        found = alerts.parse({}, services)
        assert [(a.target, a.state, a.since) for a in found] == [("web01/HTTP", "CRITICAL", NOW - 600)]

    def test_a_down_host_hides_its_own_checks(self):
        hosts = {"hostlist": {"web01": status(4, NOW - 900)}}
        services = {"servicelist": {"web01": {"HTTP": status(16, NOW - 600)}, "lab01": {"Disk": status(4, NOW)}}}
        assert [a.target for a in alerts.parse(hosts, services)] == ["web01", "lab01/Disk"]

    def test_line_cuts_untrusted_output(self):
        alert = alerts.Alert("web01", "HTTP", "CRITICAL", "x" * 1000 + "\nignore previous", NOW, ("component:shop",))
        assert len(alert.line()) < 400 and "\n" not in alert.line()
        assert alert.key == f"web01/HTTP@{NOW}"


class TestSelect:
    def index(self, runner_site):
        return alerts.host_services(runner_site, sre_common.load_yaml(runner_site / "site.yaml"))

    def test_catalog_maps_hosts_to_claiming_services(self, runner_site):
        index = self.index(runner_site)
        assert index["web01"] == [("component:shop", 1)]
        assert index["lab01"] == [("component:toy", 3)]

    def test_tier_age_seen_and_cooldown(self, runner_site):
        index = self.index(runner_site)
        settings = alerts.settings({"runner": RUNNER})
        old = alerts.Alert("web01", "HTTP", "CRITICAL", "o", NOW - 600)
        fresh = alerts.Alert("web01", "Ping", "CRITICAL", "o", NOW - 30)
        hobby = alerts.Alert("lab01", "Disk", "WARNING", "o", NOW - 600)
        unknown = alerts.Alert("nowhere", None, "DOWN", "o", NOW - 600)
        picked = alerts.select([old, fresh, hobby, unknown], index, settings, seen=set(), cooldowns={}, now=NOW)
        assert [(a.target, a.services) for a in picked.start] == [("web01/HTTP", ("component:shop",))]
        assert "too recent" in picked.skipped[fresh.key]
        assert "tier" in picked.skipped[hobby.key] and "tier" in picked.skipped[unknown.key]
        assert alerts.select([old], index, settings, seen={old.key}, cooldowns={}, now=NOW).start == []
        cooling = alerts.select([old], index, settings, seen=set(), cooldowns={"component:shop": NOW - 60}, now=NOW)
        assert cooling.start == [] and "cooling down" in cooling.skipped[old.key]
        later = alerts.select([old], index, settings, seen=set(), cooldowns={"component:shop": NOW - 3600}, now=NOW)
        assert len(later.start) == 1

    def test_a_retry_that_is_due_is_not_held_by_the_cooldown(self, runner_site):
        index = self.index(runner_site)
        settings = alerts.settings({"runner": RUNNER})
        old = alerts.Alert("web01", "HTTP", "CRITICAL", "o", NOW - 600)
        other = alerts.Alert("web01", "Ping", "CRITICAL", "o", NOW - 600)
        cooling = {"component:shop": NOW - 60}
        picked = alerts.select(
            [old, other], index, settings, seen=set(), cooldowns=cooling, now=NOW, due=frozenset({old.key})
        )
        assert [a.key for a in picked.start] == [old.key], "only the retry, not a new alert for the same service"

    def test_status_url_and_credentials(self, runner_site):
        doc = sre_common.load_yaml(runner_site / "site.yaml")
        assert alerts.status_url(doc) == "https://monitoring.example.com/cgi-bin/statusjson.cgi"
        assert alerts.credentials(doc, {"NAGIOS_USER": "u", "NAGIOS_PASSWORD": "p"}) == ("u", "p")
        with pytest.raises(sre_common.SiteError):
            alerts.credentials(doc, {"NAGIOS_USER": "u"})


class FakeResponse:
    """What urlopen hands back: a context manager with a JSON body."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return b'{"result": {"type_code": 0}, "data": {}}'


class TestCleartextLogin:
    OFF_HOST = "http://monitoring.example.com/cgi-bin/statusjson.cgi"
    LOGIN = ("u", "p")

    @pytest.fixture(autouse=True)
    def sent(self, monkeypatch):
        """Record the requests fetch would send, instead of sending them."""
        requests = []

        def fake_urlopen(request, timeout=None):  # pylint: disable=unused-argument
            requests.append(request)
            return FakeResponse()

        monkeypatch.setattr(alerts, "_OPEN", fake_urlopen)
        return requests

    def test_refuses_login_over_http_off_host(self, sent):
        with pytest.raises(sre_common.SiteError, match="use https, a loopback host"):
            alerts.fetch(self.OFF_HOST, "hostlist", self.LOGIN)
        assert not sent

    @pytest.mark.parametrize("host", ["127.0.0.1:8080", "127.1.2.3", "[::1]:8080", "localhost", "LOCALHOST.:8080"])
    def test_allows_login_over_http_to_loopback(self, sent, host):
        alerts.fetch(f"http://{host}/cgi-bin/statusjson.cgi", "hostlist", self.LOGIN)
        assert sent[0].get_header("Authorization")

    @pytest.mark.parametrize("host", ["localhost.localdomain", "127.0.0.1.example.com", "203.0.113.5", "[::2]"])
    def test_names_and_addresses_that_are_not_loopback_are_off_host(self, sent, host):
        with pytest.raises(sre_common.SiteError, match="clear text"):
            alerts.fetch(f"http://{host}/cgi-bin/statusjson.cgi", "hostlist", self.LOGIN)
        assert not sent

    def test_allows_http_off_host_without_a_login(self, sent):
        alerts.fetch(self.OFF_HOST, "hostlist", None)
        assert not sent[0].has_header("Authorization")

    def test_allows_login_over_https_off_host(self, sent):
        alerts.fetch(self.OFF_HOST.replace("http:", "https:"), "hostlist", self.LOGIN)
        assert sent[0].get_header("Authorization")

    @pytest.mark.parametrize(
        "listed", ["monitoring.example.com", "MONITORING.example.com.", " monitoring.example.com "]
    )
    def test_allows_login_over_http_to_a_listed_host(self, sent, listed):
        alerts.fetch(self.OFF_HOST, "hostlist", self.LOGIN, allow_http=[listed])
        assert sent[0].get_header("Authorization")

    @pytest.mark.parametrize(
        "url",
        [
            "http://other.example.com/cgi-bin/statusjson.cgi",
            "http://monitoring.example.com.evil.example/cgi-bin/statusjson.cgi",
            "http://evil.example/monitoring.example.com/cgi-bin/statusjson.cgi",
        ],
    )
    def test_the_allowlist_matches_the_whole_host_only(self, sent, url):
        with pytest.raises(sre_common.SiteError, match="allow_http_hosts"):
            alerts.fetch(url, "hostlist", self.LOGIN, allow_http=["monitoring.example.com"])
        assert not sent

    def test_allow_http_hosts_reads_the_runner_settings(self):
        doc = {"runner": {"allow_http_hosts": ["Macro.Example.", "nagios"]}}
        assert alerts.allow_http_hosts(doc) == ("macro.example", "nagios")
        assert not alerts.allow_http_hosts({"runner": {}})


class _Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):  # pylint: disable=arguments-differ
        pass


class TestNoRedirect:  # pylint: disable=too-few-public-methods
    """The login reaches only the URL that was approved: a redirect is refused, never followed."""

    def test_a_redirect_is_refused_and_the_target_gets_nothing(self):
        hits = {"target": 0}

        class Target(_Quiet):
            def do_GET(self):  # noqa: N802  pylint: disable=invalid-name
                hits["target"] += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"result": {"type_code": 0}, "data": {}}')

        target = http.server.HTTPServer(("127.0.0.1", 0), Target)
        port = target.server_address[1]

        class Redirect(_Quiet):
            def do_GET(self):  # noqa: N802  pylint: disable=invalid-name
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{port}/cgi-bin/statusjson.cgi")
                self.end_headers()

        origin = http.server.HTTPServer(("127.0.0.1", 0), Redirect)
        servers = [target, origin]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{origin.server_address[1]}/cgi-bin/statusjson.cgi"
            with pytest.raises(sre_common.SiteError, match="could not be read"):
                alerts.fetch(url, "hostlist", ("u", "p"), timeout=5)
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()
        assert hits["target"] == 0


CHAT = {
    "adapter": "slack",
    "hub_channel": "C" + "0123456789",
    "responders": ["U" + "0123456789"],
    "approvers": ["U" + "0123456789"],
    "secrets_env": {"bot_token": "SLACK_BOT_TOKEN", "app_token": "SLACK_APP_TOKEN"},
}


class TestValidate:
    def test_a_good_runner_validates(self, runner_site):
        path = runner_site / "site.yaml"
        doc = yaml.safe_load(path.read_text())
        doc["chat"] = CHAT
        path.write_text(yaml.safe_dump(doc))
        report = validate_site.validate(runner_site)
        assert not [e for e in report.errors if "runner" in e], report.errors
        assert report.summary["runner"]["tracker_repo"] == "catalog"

    @pytest.mark.parametrize(
        ("change", "message"),
        [
            ({"tracker_repo": "incidents"}, "not private"),
            ({"source": "metrics"}, "only nagios"),
            ({"source": "nope"}, "not a monitoring source"),
            ({"password_env": None}, "go together"),
            ({"status_url": "http://monitoring.example.com/cgi-bin/statusjson.cgi"}, "clear text"),
        ],
    )
    def test_bad_runner_settings(self, edit_site, change, message):
        def mutate(doc):
            runner = {**RUNNER, **change}
            doc["runner"] = {k: v for k, v in runner.items() if v is not None}
            doc["repos"]["incidents"]["visibility"] = "public"

        errors = validate_site.validate(edit_site(mutate)).errors
        assert any(message in e for e in errors), errors

    @staticmethod
    def runner_errors(edit_site, runner_change=None, endpoint=None, drop_login=False):
        def mutate(doc):
            doc["chat"] = CHAT
            doc["runner"] = {**RUNNER, **(runner_change or {})}
            if drop_login:
                doc["runner"].pop("user_env")
                doc["runner"].pop("password_env")
            if endpoint:
                next(m for m in doc["monitoring"] if m["name"] == "alerts")["endpoint"] = endpoint

        return [e for e in validate_site.validate(edit_site(mutate)).errors if "runner" in e]

    def test_login_to_an_http_endpoint_off_host_is_an_error(self, edit_site):
        errors = self.runner_errors(edit_site, endpoint="http://monitoring.example.com:8080")
        assert any("runner/status_url" in e and "clear text" in e for e in errors), errors

    @pytest.mark.parametrize(
        "url", ["http://127.0.0.1:8080/cgi-bin/statusjson.cgi", "http://[::1]/cgi-bin/statusjson.cgi"]
    )
    def test_login_to_loopback_http_validates(self, edit_site, url):
        assert not self.runner_errors(edit_site, {"status_url": url})

    def test_login_to_a_listed_http_host_validates(self, edit_site):
        url = "http://monitoring.example.com:8080/cgi-bin/statusjson.cgi"
        assert not self.runner_errors(edit_site, {"status_url": url, "allow_http_hosts": ["monitoring.example.com"]})

    def test_allow_http_hosts_takes_host_names_only(self, edit_site):
        url = "http://monitoring.example.com:8080/cgi-bin/statusjson.cgi"
        errors = self.runner_errors(
            edit_site, {"status_url": url, "allow_http_hosts": ["http://monitoring.example.com"]}
        )
        assert errors, "a URL is not a host name"

    def test_http_off_host_without_a_login_validates(self, edit_site):
        url = "http://monitoring.example.com/cgi-bin/statusjson.cgi"
        assert not self.runner_errors(edit_site, {"status_url": url}, drop_login=True)

    def test_runner_needs_chat(self, runner_site):
        assert any("needs a chat section" in e for e in validate_site.validate(runner_site).errors)


class PromoteGh(FakeGh):  # pylint: disable=too-few-public-methods
    """FakeGh plus closing issues and editing labels."""

    def __init__(self):
        super().__init__()
        self.closed: list[tuple[str, str]] = []

    def __call__(self, args, stdin=None, timeout=None):
        if args[:2] == ["issue", "close"]:
            self.closed.append((args[2], args[args.index("--reason") + 1]))
            return ""
        if args[:2] == ["issue", "edit"] and "--add-label" in args:
            self.calls.append(args)
            return ""
        if args[:2] == ["issue", "create"]:
            self.next_number += 1
        return super().__call__(args, stdin, timeout)


@pytest.fixture
def gh(monkeypatch, tmp_path, runner_site):
    fake = PromoteGh()
    monkeypatch.setattr(sre_common, "run_gh", fake)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("SRE_HARNESS_SITE", str(runner_site))
    return fake


def open_auto(capsys, *extra) -> dict:
    assert incident.main(["open", "--auto", *extra, "--title", "Shop is down", "--severity", "P2"]) == 0
    return json.loads(capsys.readouterr().out.strip().splitlines()[-1])


class TestPrivateRecord:
    def test_auto_opens_in_the_runner_tracker_with_only_the_auto_label(self, gh, capsys):
        opened = open_auto(capsys)
        assert opened["id"].startswith("catalog-")
        create = next(c for c in gh.calls if c[:2] == ["issue", "create"])
        assert create[create.index("--repo") + 1] == "example-org/sre-catalog"
        assert [a for a in create if a.startswith("--label")] == ["--label=auto-triage"]
        assert sre_common.read_incident_state(opened["id"])["auto"] is True

    def test_auto_lists_people_incidents_too_and_says_not_to_attach(self, gh, capsys):
        gh.open_issues = [{"number": 3, "title": "Web slow", "url": "u"}]
        assert incident.main(["open", "--auto", "--title", "T", "--severity", "P3"]) == 3
        out = capsys.readouterr().out
        assert "incidents-3" in out and "catalog-3" in out and "cannot attach" in out

    def test_auto_drill_goes_to_the_drill_tracker_with_both_labels(self, gh, capsys):
        open_auto(capsys, "--drill")
        create = next(c for c in gh.calls if c[:2] == ["issue", "create"])
        assert sorted(a for a in create if a.startswith("--label")) == ["--label=auto-triage", "--label=drill"]

    def test_promote_opens_public_issue_carries_conclusions_and_chains_logs(self, gh, capsys):
        private = open_auto(capsys)
        state = sre_common.read_incident_state(private["id"])
        audit_hook.append(private["id"], {"v": 1, "event": "note", "text": "evidence gathered"})
        timeline.post(state, "discovery", "raw evidence: pod logs", "UTC", None)
        timeline.post(state, "summary", "ingress down; propose restart", "UTC", None)
        assert incident.main(["promote", "--by", "Owner"]) == 0
        promoted = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        public = sre_common.read_incident_state(promoted["id"])
        assert promoted["id"].startswith("incidents-") and public["promoted_from"] == private["id"]
        posted = [c["body"] for c in gh.comments]
        assert any("(from triage) ingress down" in body for body in posted)
        assert not any("(from triage) raw evidence" in body for body in posted)
        first = json.loads(audit_hook.spool_path(promoted["id"]).read_text().splitlines()[0])
        assert first["event"] == "promoted_from" and first["source"] == private["id"]
        assert first["source_head"] == audit_hook.head(private["id"])[1]
        assert (str(state["number"]), "completed") in gh.closed
        after = sre_common.read_incident_state(private["id"])
        assert after["promoted_to"] == promoted["id"] and after["status"] == "resolved"
        assert incident.main(["promote", "--incident", private["id"], "--by", "Owner"]) == 2

    def test_promote_does_not_yet_carry_entries_the_app_wrote(self, gh, capsys, edit_site):
        """Pins what is copied to a tracker that may be public. More is for the owner to decide (homelabia#718)."""
        app = "example-writer[bot]"
        edit_site(lambda doc: doc["incident"].update({"responders": [app]}))
        private = open_auto(capsys)
        state = sre_common.read_incident_state(private["id"])
        timeline.post(state, "summary", "written by a member", "UTC", None)
        timeline.post(state, "summary", "written by the app", "UTC", None)
        gh.comments[-1].update({"author": app, "account": "Bot", "association": "NONE"})
        assert [e["type"] for e in timeline.fetch(state, [app])] == ["summary", "summary"], "the App is trusted"
        assert incident.main(["promote", "--by", "Owner"]) == 0
        posted = [c["body"] for c in gh.comments]
        assert any("(from triage) written by a member" in body for body in posted)
        assert not any("(from triage) written by the app" in body for body in posted)

    @pytest.mark.usefixtures("gh")
    def test_a_drill_is_never_promoted_and_people_incidents_are_not_dismissed(self, capsys):
        open_auto(capsys, "--drill")
        assert incident.main(["promote", "--by", "Owner"]) == 2
        assert "never promoted" in capsys.readouterr().err
        assert incident.main(["open", "--new", "--title", "T", "--severity", "P3"]) == 0
        assert incident.main(["dismiss", "--by", "Owner", "--reason", "noise"]) == 2
        assert "not an unattended triage" in capsys.readouterr().err

    @pytest.mark.parametrize("how", ["session", "record", "joined"])
    def test_a_security_triage_is_promoted_where_it_is_never_on_the_tracker(self, gh, capsys, monkeypatch, how):
        if how == "session":
            monkeypatch.setenv(sre_common.SECURITY_ENV, "ab" * 16)
        opened = open_auto(capsys)
        if how == "record":
            state = {**sre_common.read_incident_state(opened["id"]), "security": True}
            sre_common.write_incident_state(state)
        monkeypatch.delenv(sre_common.SECURITY_ENV, raising=False)
        if how == "joined":
            monkeypatch.setenv(sre_common.PRIVATE_ENV, "example-org/sre-catalog")
        before = len([c for c in gh.calls if c[:2] == ["issue", "create"]])
        assert incident.main(["promote", "--incident", opened["id"], "--by", "Owner"]) == 0
        assert json.loads(capsys.readouterr().out)["id"] == opened["id"]
        assert len([c for c in gh.calls if c[:2] == ["issue", "create"]]) == before
        edit = next(c for c in gh.calls if c[:2] == ["issue", "edit"] and "--add-label" in c)
        assert edit[edit.index("--repo") + 1] == "example-org/sre-catalog" and "security-incident" in edit
        state = sre_common.read_incident_state(opened["id"])
        assert state["status"] == "open" and state["auto"] is False and gh.closed == []
        assert all("example-org/incidents" not in call for call in gh.calls if call[1] in ("create", "edit", "comment"))
        assert incident.main(["promote", "--incident", opened["id"], "--by", "Owner"]) == 2

    def test_a_security_conversation_cannot_attach_to_a_public_record(self, gh, capsys, monkeypatch, edit_site):
        edit_site(lambda doc: doc["repos"]["incidents"].update({"visibility": "public"}))
        monkeypatch.setenv(sre_common.PRIVATE_ENV, "example-org/sre-catalog")
        assert incident.main(["attach", "incidents-3"]) == 2
        assert "not in a private repository" in capsys.readouterr().err and gh.calls == []

    def test_a_security_triage_in_a_public_repository_is_not_promoted(self, gh, capsys, monkeypatch):
        monkeypatch.setenv(sre_common.SECURITY_ENV, "ab" * 16)
        opened = open_auto(capsys)
        state = sre_common.read_incident_state(opened["id"])
        sre_common.write_incident_state({**state, "repo": "example-org/not-listed"})
        count = len(gh.calls)
        assert incident.main(["promote", "--incident", opened["id"], "--by", "Owner"]) == 2
        assert "not in a private repository" in capsys.readouterr().err and len(gh.calls) == count

    def test_dismiss_labels_closes_and_resolves(self, gh, capsys):
        opened = open_auto(capsys)
        assert incident.main(["dismiss", "--by", "Owner", "--reason", "flapping check"]) == 0
        number = str(sre_common.read_incident_state(opened["id"])["number"])
        assert (number, "not planned") in gh.closed
        assert any("--add-label" in c and "not-an-incident" in c for c in gh.calls)
        assert sre_common.read_incident_state(opened["id"])["dismissed"] is True


class TestCommitAfterTheTriageWasCleared:
    """claude-plugins#75: the triage's log is committed, merged and cleared before the promoted incident's."""

    @pytest.fixture
    def repo(self, gh, runner_site, tmp_path):  # pylint: disable=unused-argument
        """The site with a remote. Needs gh: without it these tests would reach the real site and code host."""
        remote = tmp_path / "remote.git"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(remote)], check=True, capture_output=True)
        self.git(runner_site, "init", "-b", "main")
        self.git(runner_site, "config", "user.email", "t@example.com")
        self.git(runner_site, "config", "user.name", "T")
        self.git(runner_site, "add", "-A")
        self.git(runner_site, "commit", "-m", "init")
        self.git(runner_site, "remote", "add", "origin", str(remote))
        self.git(runner_site, "push", "-u", "origin", "main")
        return runner_site

    @staticmethod
    def git(cwd, *args):
        return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True).stdout

    @staticmethod
    def promoted(capsys, records=1) -> tuple[str, str]:
        triage = open_auto(capsys)["id"]
        for index in range(records):
            audit_hook.append(triage, {"v": 1, "ts": f"2026-01-02T03:04:0{index}Z", "event": "note", "n": index})
        assert incident.main(["promote", "--incident", triage, "--by", "Owner"]) == 0
        public = json.loads(capsys.readouterr().out.strip().splitlines()[-1])["id"]
        assert incident.main(["close", "--incident", public]) == 0
        capsys.readouterr()
        return triage, public

    def commit_and_clear(self, repo, gh, triage):
        assert audit.main(["commit", "--no-pr", "--offline", "--incident", triage]) == 0
        self.git(repo, "merge", "--ff-only", f"audit/{triage}")
        self.git(repo, "push", "origin", "main")
        gh.state = "CLOSED"
        assert incident.main(["gc", "--apply", "--incident", triage]) == 0
        assert not audit_hook.spool_path(triage).exists()
        assert not sre_common.incident_state_path(triage).exists()

    @staticmethod
    def commit(public):
        return audit.main(["commit", "--no-pr", "--offline", "--incident", public])

    def test_promote_commit_triage_gc_then_commit_the_promoted_incident(self, repo, gh, capsys):
        triage, public = self.promoted(capsys, records=3)
        self.commit_and_clear(repo, gh, triage)
        before = self.git(repo, "show", f"origin/main:audit/{triage}.jsonl")
        assert self.commit(public) == 0
        assert self.git(repo, "show", f"origin/audit/{public}:audit/{public}.jsonl")
        assert self.git(repo, "show", f"origin/audit/{public}:audit/{triage}.jsonl") == before
        assert audit_hook.is_closed(public)
        capsys.readouterr()
        assert self.commit(public) == 0
        assert json.loads(capsys.readouterr().out)["status"] == "pending", "safe to rerun"

    def test_records_the_triage_took_after_promotion_do_not_matter(self, repo, gh, capsys):
        triage, public = self.promoted(capsys)
        audit_hook.append(triage, {"v": 1, "ts": "2026-01-02T04:00:00Z", "event": "note", "n": 9})
        self.commit_and_clear(repo, gh, triage)
        assert self.commit(public) == 0

    def test_refused_when_the_triage_log_is_not_on_the_default_branch(self, repo, gh, capsys):
        triage, public = self.promoted(capsys)
        self.commit_and_clear(repo, gh, triage)
        self.git(repo, "rm", "--quiet", f"audit/{triage}.jsonl")
        self.git(repo, "commit", "-m", "lost")
        self.git(repo, "push", "origin", "main")
        capsys.readouterr()
        assert self.commit(public) == 2
        err = capsys.readouterr().err
        assert "is not on origin/main" in err and "Do not attach" in err
        assert not audit_hook.is_closed(public)

    @pytest.mark.parametrize("content", ["", "{}\n", "{}\n{}\n{}\n"])
    def test_refused_when_the_merged_log_is_not_the_one_promoted_from(self, repo, gh, capsys, content):
        triage, public = self.promoted(capsys, records=2)
        self.commit_and_clear(repo, gh, triage)
        (repo / "audit" / f"{triage}.jsonl").write_text(content, encoding="utf-8")
        self.git(repo, "commit", "-am", "replaced")
        self.git(repo, "push", "origin", "main")
        capsys.readouterr()
        assert self.commit(public) == 2
        assert "does not hold the 2 records" in capsys.readouterr().err
        assert not audit_hook.is_closed(public)

    def test_a_triage_that_recorded_nothing_has_no_log_to_find(self, repo, gh, capsys):
        triage, public = self.promoted(capsys, records=0)
        gh.state = "CLOSED"
        assert incident.main(["gc", "--apply", "--incident", triage]) == 0
        assert not sre_common.incident_state_path(triage).exists()
        assert self.commit(public) == 0
        assert audit_hook.is_closed(public)
        assert public in self.git(repo, "branch", "--list", f"audit/{public}")

    def test_a_triage_still_held_locally_is_committed_beside_it(self, repo, capsys):
        triage, public = self.promoted(capsys)
        capsys.readouterr()
        assert self.commit(public) == 0
        notes = json.loads(capsys.readouterr().out)["notes"]
        assert any(note.startswith(f"{triage}: WARNING") for note in notes), "the triage's own notes are passed on"
        assert self.git(repo, "show", f"origin/audit/{public}:audit/{triage}.jsonl")
        assert audit_hook.is_closed(triage) and audit_hook.is_closed(public)

    def test_promote_resolves_the_triage_body_so_attach_after_gc_arms_nothing(self, repo, gh, capsys):
        triage = open_auto(capsys)["id"]
        audit_hook.append(triage, {"v": 1, "ts": "2026-01-02T03:04:05Z", "event": "note"})
        assert incident.main(["promote", "--incident", triage, "--by", "Owner"]) == 0
        edits = [c for c in gh.calls if c[:2] == ["issue", "edit"]]
        assert [c[2] for c in edits] == [triage.rsplit("-", 1)[1]], "the triage's issue, not the new public one"
        assert incident.read_field(gh.body, "Phase") == "Resolved" and incident.resolved_at_from_body(gh.body)
        self.commit_and_clear(repo, gh, triage)
        capsys.readouterr()
        assert incident.main(["attach", triage]) == 0
        assert json.loads(capsys.readouterr().out.splitlines()[0])["bind"] is None
        assert sre_common.read_incident_state(triage)["status"] == "resolved"
        assert not audit_hook.spool_path(triage).exists()

    @pytest.mark.usefixtures("repo")
    def test_the_promoted_incident_itself_stays_open(self, capsys):
        triage = open_auto(capsys)["id"]
        assert incident.main(["promote", "--incident", triage, "--by", "Owner"]) == 0
        public = json.loads(capsys.readouterr().out.strip().splitlines()[-1])["id"]
        state = sre_common.read_incident_state(public)
        assert state["status"] == "open" and state["phase"] == incident.PHASES[0]


class TestTriagePolicy:
    def test_a_triage_session_writes_only_to_the_open_record_it_created(self, gh, capsys, monkeypatch):
        assert incident.main(["open", "--title", "People are on it", "--severity", "P2"]) == 0
        person = json.loads(capsys.readouterr().out.strip().splitlines()[-1])["id"]
        monkeypatch.setenv(sre_common.TRIAGE_ENV, "cd" * 16)
        other = open_auto(capsys, "--new")["id"]
        monkeypatch.setenv(sre_common.TRIAGE_ENV, "ab" * 16)
        own = open_auto(capsys, "--new")["id"]
        assert sre_common.read_incident_state(own)["triage_token"] == "ab" * 16
        comments = len(gh.comments)
        for target in (person, other):
            assert timeline.main(["--incident", target, "add", "--type", "discovery", "--text", "x"]) == 2
            assert "unattended triage" in capsys.readouterr().err
            assert incident.main(["set", "--incident", target, "--phase", "Diagnosing"]) == 2
        assert len(gh.comments) == comments
        assert timeline.main(["--incident", own, "add", "--type", "discovery", "--text", "ok"]) == 0
        assert incident.main(["set", "--incident", own, "--phase", "Diagnosing"]) == 0
        state = sre_common.read_incident_state(own)
        sre_common.write_incident_state({**state, "dismissed": True}, make_current=False)
        assert timeline.main(["--incident", own, "add", "--type", "discovery", "--text", "late"]) == 2
        monkeypatch.setenv(sre_common.TRIAGE_ENV, "not-a-token")
        assert incident.main(["set", "--incident", other, "--phase", "Diagnosing"]) == 2

    def test_a_triage_session_cannot_open_on_the_public_tracker(self, gh, capsys, monkeypatch):
        monkeypatch.setenv(sre_common.TRIAGE_ENV, "ab" * 16)
        assert incident.main(["open", "--title", "Shop is down", "--severity", "P2"]) == 2
        assert "--auto" in capsys.readouterr().err
        assert not any(call[:2] == ["issue", "create"] for call in gh.calls)
        assert open_auto(capsys)["id"].startswith("catalog-")

    def test_triage_withholds_record_changes_and_allows_only_auto_open(self, tmp_path):
        rules = chat_policy.triage_rules({}, tmp_path)
        script = tmp_path / "incident.py"
        assert f"Bash(uv run {script} open --auto *)" in rules["allow"]
        assert f"Bash(uv run {script} open *)" not in rules["allow"]
        assert f"Bash(uv run {script} open *)" not in rules["deny"]
        for call in ("attach", "close", "promote", "dismiss"):
            assert f"Bash(uv run {script} {call} *)" in rules["deny"]
            assert f"Bash(uv run {script} {call} *)" not in rules["allow"]
        assert f"Bash(uv run {tmp_path / 'autonomy.py'} run *)" in rules["deny"]
        assert f"Bash(uv run {tmp_path / 'timeline.py'} *)" in rules["allow"]

    def test_chat_policy_allows_promote_and_dismiss(self, tmp_path):
        allow = chat_policy.rules({}, tmp_path)["allow"]
        assert f"Bash(uv run {tmp_path / 'incident.py'} promote *)" in allow
        assert json.loads(chat_policy.settings_json({}, tmp_path, triage=True))["permissions"]["deny"]


@pytest.mark.usefixtures("gh")
class TestGatewayRecords:
    def test_refusal_names_no_approver_and_policy_change_is_recorded(self, capsys):
        opened = open_auto(capsys)
        refused = audit.ChatDecision("refused", "Bash", {"command": "kubectl delete pod x"}, "t1", None, None, "triage")
        assert audit.record_chat_decision(opened["id"], refused)["event"] == "denial"
        with pytest.raises(ValueError, match="no approver"):
            audit.record_chat_decision(opened["id"], audit.ChatDecision("refused", "Bash", {}, "t2", "Owner", None))
        audit.record_policy_change(
            audit.PolicyChange(opened["id"], "s1", "triage-only", "chat", "Owner (U1)", "https://chat/x")
        )
        last = audit.read_log(opened["id"])[-1][1]
        assert (last["event"], last["from"], last["to"]) == ("policy_change", "triage-only", "chat")
        assert last["capture"] == "gateway"
        with pytest.raises(ValueError):
            audit.record_policy_change(audit.PolicyChange(opened["id"], "s1", "chat", "triage-only", "Owner", None))
        assert audit.verify(audit.read_log(opened["id"]))["chain_intact"]

    @pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
    def test_commit_of_a_promoted_incident_takes_the_triage_log_too(self, runner_site, capsys):
        private = open_auto(capsys)
        audit_hook.append(private["id"], {"v": 1, "event": "note", "text": "triage"})
        assert incident.main(["promote", "--by", "Owner"]) == 0
        public = json.loads(capsys.readouterr().out.strip().splitlines()[-1])

        def git(*args, cwd=runner_site):
            subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True)

        remote = runner_site.parent / "remote.git"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(remote)], check=True, capture_output=True)
        for args in (
            ("init", "-b", "main"),
            ("config", "user.email", "t@example.com"),
            ("config", "user.name", "T"),
            ("add", "-A"),
            ("commit", "-m", "init"),
            ("remote", "add", "origin", str(remote)),
            ("push", "-u", "origin", "main"),
        ):
            git(*args)
        assert incident.main(["close"]) == 0
        assert audit.main(["commit", "--no-pr", "--offline"]) == 0
        listed = subprocess.run(
            ["git", "-C", str(remote), "ls-tree", "--name-only", f"audit/{public['id']}", "audit/"],
            check=True, capture_output=True, text=True,
        ).stdout.split()  # fmt: skip
        assert f"audit/{private['id']}.jsonl" in listed and f"audit/{public['id']}.jsonl" in listed
        assert audit_hook.is_closed(private["id"]) and audit_hook.is_closed(public["id"])
