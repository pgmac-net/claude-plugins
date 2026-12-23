"""Tests for probes/security_probe.py (homelabia#296).

Run: uv run --with pytest pytest tests/probes/test_security_probe.py
"""

# pylint: disable=missing-function-docstring,protected-access,too-many-arguments
# pylint: disable=too-few-public-methods,import-error
import importlib.util
import sys
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "probes" / "security_probe.py"
SPEC = importlib.util.spec_from_file_location("security_probe", SCRIPT)
security_probe = importlib.util.module_from_spec(SPEC)
sys.modules["security_probe"] = security_probe
SPEC.loader.exec_module(security_probe)  # type: ignore[union-attr]

NOW = security_probe.parse_time("2026-12-03T08:00:00Z")
HOUR = 3600.0
CONFIG = security_probe.Config(
    dt_url="https://dt.example", owner="example-org", trusted_authors="owner-login", triage_authors="owner-login"
)


def project(  # noqa: PLR0913
    name,
    source="image",
    exposure=None,
    *,
    age_h=1.0,
    latest=True,
    active=True,
    uuid=None,
):
    tags = [{"name": f"source:{source}"}] if source else []
    if exposure:
        tags.append({"name": f"exposure:{exposure}"})
    return {
        "name": name,
        "uuid": uuid or f"uuid-{name}",
        "isLatest": latest,
        "active": active,
        "lastBomImport": int((NOW - age_h * HOUR) * 1000),
        "tags": tags,
    }


def finding(vuln_id, severity="HIGH", *, attributed_h=2.0, suppressed=False):
    return {
        "vulnerability": {"vulnId": vuln_id, "severity": severity},
        "analysis": {"isSuppressed": suppressed},
        "attribution": {"attributedOn": int((NOW - attributed_h * HOUR) * 1000)},
    }


def issue(  # noqa: PLR0913
    fp,
    *,
    repo="example-org/tracker",
    author="owner-login",
    state="OPEN",
    age_h=30.0,
    labels=("security",),
    private=True,
    comments=(),
):
    return {
        "number": 7,
        "body": f"text\n\n<!-- {fp} -->\n",
        "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - age_h * HOUR)),
        "state": state,
        "author": {"__typename": "User", "login": author},
        "repository": {"nameWithOwner": repo, "isPrivate": private},
        "labels": {"nodes": [{"name": n} for n in labels]},
        "comments": {"nodes": list(comments)},
    }


def triage_comment(fp, author="owner-login"):
    return {
        "author": {"__typename": "User", "login": author},
        "body": f"triage\n<!-- sre-triage:{fp} -->",
    }


def package_body(fps, key="dt-pkg:p:tar@7.5.22", absent=False):
    lines = ["## tar 7.5.22", "", f"<!-- dt-advisories: {' '.join(fps)} -->"]
    if absent:
        lines.append("<!-- dt-absent-since:2026-12-01 -->")
    lines.append(f"<!-- {key} -->")
    return "\n".join(lines) + "\n"


def package_issue(fps, **kwargs):
    node = issue("unused", **kwargs)
    node["body"] = package_body(fps)
    return node


def added_comment(age_h, author="owner-login"):
    return {
        "author": {"__typename": "User", "login": author},
        "body": "Added GHSA-x.\n<!-- dt-advisory-added -->",
        "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - age_h * HOUR)),
    }


# --- fingerprints ---------------------------------------------------------------------


def test_fingerprint_matches_the_filer():
    assert security_probe.fingerprint("registry.example:5000/nagios", "GHSA-ab:cd") == (
        "dt:registry.example:5000/nagios:GHSA-abcd"
    )
    assert security_probe.fingerprint("a--b c", "CVE-1") == "dt:a-bc:CVE-1"


def test_marker_only_counts_on_the_last_line():
    assert security_probe.finding_marker("x\n<!-- dt:p:CVE-1 -->\n\n") == "dt:p:CVE-1"
    assert security_probe.finding_marker("<!-- dt:p:CVE-1 -->\nquoted after") is None


# --- coverage -----------------------------------------------------------------------


def test_coverage_limits_per_source():
    projects = [
        project("guest01", "server", age_h=47),
        project("guest02", "server", age_h=49),
        project("img/a", "image", age_h=150),
        project("img/b", "image", age_h=220),
        project("repo", "repo", age_h=900),
        project("saas", "saas", age_h=900),
    ]
    result = security_probe.evaluate_coverage(projects, CONFIG, NOW)
    assert {labels["project"]: ok for labels, ok in result.series} == {
        "guest01": True,
        "guest02": False,
        "img/a": True,
        "img/b": False,
    }
    assert len(result.failures) == 2


def test_an_image_a_little_over_a_week_old_still_passes():
    """The scanner re-uploads after 7 days and runs daily, so a BOM can pass 8 days (#474)."""
    result = security_probe.evaluate_coverage([project("img/a", "image", age_h=200)], CONFIG, NOW)
    assert result.series == [({"project": "img/a"}, True)]


def test_coverage_uses_the_latest_active_version():
    projects = [
        project("img/a", age_h=300, latest=False, uuid="old"),
        project("img/a", age_h=1, latest=True, uuid="new"),
        project("img/c", age_h=1, active=False),
    ]
    result = security_probe.evaluate_coverage(projects, CONFIG, NOW)
    assert result.series == [({"project": "img/a"}, True)]


def test_coverage_with_no_scheduled_projects_fails():
    result = security_probe.evaluate_coverage([project("r", "repo")], CONFIG, NOW)
    assert result.series == [({}, False)]


# --- feeds --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("published", "ok"),
    [("2026-12-02T08:00:00Z", True), ("2026-12-01T19:00:00Z", False), (None, False)],
)
def test_feed_freshness(published, ok):
    assert security_probe.evaluate_feed(published, "nvd", CONFIG, NOW).series == [({}, ok)]


def ghsa_result(dt_newest, missing, now):
    return security_probe.evaluate_missing(dt_newest, missing, "ghsa", CONFIG, security_probe.parse_time(now))


@pytest.mark.parametrize(
    ("dt_newest", "missing", "now", "ok"),
    [
        ("2026-12-12T00:40:59Z", None, "2026-12-14T16:00:00Z", True),  # a quiet weekend: nothing is missing
        # The Monday after it: GitHub's first advisory in 63h, ten minutes old, then until DT's daily sync.
        ("2026-12-12T00:40:59Z", "2026-12-14T16:11:20Z", "2026-12-14T16:21:00Z", True),
        ("2026-12-12T00:40:59Z", "2026-12-14T16:11:20Z", "2026-12-15T02:11:00Z", True),
        ("2026-12-12T00:40:59Z", "2026-12-14T16:11:20Z", "2026-12-16T04:00:00Z", True),  # 35.8h
        ("2026-12-12T00:40:59Z", "2026-12-14T16:11:20Z", "2026-12-16T04:30:00Z", False),  # 36.3h: the sync is stuck
        (None, None, "2026-12-14T16:00:00Z", False),
    ],
)
def test_ghsa_fails_only_when_an_advisory_has_been_missing_too_long(dt_newest, missing, now, ok):
    result = ghsa_result(dt_newest, missing, now)
    assert result.series == [({}, ok)]
    assert bool(result.failures) is not ok


def test_ghsa_failure_names_both_sides():
    failure = ghsa_result("2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", "2026-12-05T00:00:00Z").failures[0]
    assert "missing an advisory for 72h" in failure and "2026-12-01" in failure and "2026-12-02" in failure


def test_the_nvd_query_filters_by_text_and_picks_an_nvd_entry(monkeypatch):
    """A day of GHSA entries must not hide NVD ones (homelabia#474)."""
    seen = {}

    def fake_get(self, path, params):  # pylint: disable=unused-argument
        seen.update(params)
        return [
            {"source": "GITHUB", "published": "2026-12-06T00:00:00Z"},
            {"source": "NVD", "published": "2026-12-05T08:00:00Z"},
        ], {}

    monkeypatch.setattr(security_probe.Dtrack, "_get", fake_get)
    dt = security_probe.Dtrack(CONFIG)
    assert dt.newest_published("NVD", "CVE-") == "2026-12-05T08:00:00Z"
    assert seen["searchText"] == "CVE-" and seen["sortName"] == "published"


def test_github_newest_advisory_reads_the_first_reviewed_one(monkeypatch, tmp_path):
    token = tmp_path / "token"
    token.write_text("t0ken\n")
    seen = {}

    def fake_request(url, headers, **_kwargs):
        seen["url"], seen["auth"] = url, headers["Authorization"]
        return [{"ghsa_id": "GHSA-1", "published_at": "2026-12-05T00:16:01Z"}], {}

    monkeypatch.setattr(security_probe, "_request", fake_request)
    gh = security_probe.GitHub(security_probe.Config(github_token_file=str(token)))
    assert gh.newest_advisory() == "2026-12-05T00:16:01Z"
    assert "type=reviewed" in seen["url"] and "per_page=1" in seen["url"] and seen["auth"] == "Bearer t0ken"
    for bad in ([], {"message": "x"}, [{"ghsa_id": "GHSA-1"}]):
        monkeypatch.setattr(security_probe, "_request", lambda *_a, _bad=bad, **_k: (_bad, {}))
        with pytest.raises(security_probe.ProbeError):
            gh.newest_advisory()


def advisory(published, reviewed=None, withdrawn=None):
    return {"published_at": published, "github_reviewed_at": reviewed or published, "withdrawn_at": withdrawn}


def missing_since(monkeypatch, tmp_path, newest, listed, dt_newest="2026-12-12T00:40:59Z"):
    """GitHub.missing_since against a fake API; returns (answer, urls asked)."""
    token = tmp_path / "token"
    token.write_text("t0ken\n")
    urls = []

    def fake_request(url, _headers, **_kwargs):
        urls.append(url)
        return ([advisory(newest)] if "per_page=1&" in f"{url}&" else listed), {}

    monkeypatch.setattr(security_probe, "_request", fake_request)
    gh = security_probe.GitHub(security_probe.Config(github_token_file=str(token)))
    return gh.missing_since(dt_newest), urls


def test_nothing_is_missing_when_dt_has_githubs_newest(monkeypatch, tmp_path):
    answer, urls = missing_since(monkeypatch, tmp_path, "2026-12-12T00:40:59Z", [])
    assert answer is None and len(urls) == 1


def test_missing_since_is_the_oldest_advisory_dt_lacks(monkeypatch, tmp_path):
    listed = [
        advisory("2026-12-12T00:40:59Z"),  # DT has this one
        advisory("2026-12-13T00:00:00Z", withdrawn="2026-12-13T01:00:00Z"),
        advisory("2026-12-14T16:11:20Z"),
        advisory("2026-12-14T16:13:57Z"),
    ]
    answer, urls = missing_since(monkeypatch, tmp_path, "2026-12-14T16:13:57Z", listed)
    assert answer == "2026-12-14T16:11:20Z"
    assert "published=%3E%3D2026-12-12T00%3A40%3A59Z" in urls[1] and "direction=asc" in urls[1]


def test_an_advisory_reviewed_late_is_missing_only_since_its_review(monkeypatch, tmp_path):
    late = [advisory("2026-12-13T00:00:00Z", reviewed="2026-12-15T09:00:00Z"), advisory("2026-12-15T10:00:00Z")]
    answer, _ = missing_since(monkeypatch, tmp_path, "2026-12-15T10:00:00Z", late)
    assert answer == "2026-12-15T09:00:00Z"


@pytest.mark.parametrize("listed", [[], {"message": "x"}, [{"ghsa_id": "GHSA-1"}]])
def test_an_unusable_advisory_list_fails_closed(monkeypatch, tmp_path, listed):
    with pytest.raises(security_probe.ProbeError):
        missing_since(monkeypatch, tmp_path, "2026-12-14T16:11:20Z", listed)


# --- detection ----------------------------------------------------------------------


def test_detection_scope_is_public_or_untagged_and_never_saas():
    projects = [
        project("pub", exposure="public"),
        project("untagged"),
        project("int", exposure="internal"),
        project("saas", "saas", "public"),
    ]
    assert [p["name"] for p in security_probe.detection_scope(projects)] == [
        "pub",
        "untagged",
    ]


def test_serious_findings_filter():
    p = project("img/a")
    found = security_probe.serious_findings(
        p,
        [
            finding("CVE-1", "CRITICAL"),
            finding("CVE-2", "MEDIUM"),
            finding("CVE-3", suppressed=True),
            finding("CVE-4", attributed_h=24 * 300),  # old findings are recorded too
        ],
    )
    assert found == {"dt:img/a:CVE-1": "CRITICAL", "dt:img/a:CVE-4": "HIGH"}


def test_first_run_seeds_everything_as_known():
    current = {"dt:p:CVE-1": "HIGH"}
    seen = security_probe.update_seen({}, current, NOW, seeding=True)
    assert seen == {"dt:p:CVE-1": 0.0}
    assert not security_probe.overdue(current, seen, CONFIG, NOW + 10 * HOUR)


def test_a_new_fingerprint_is_due_after_detect_minutes():
    current = {"dt:p:CVE-1": "HIGH", "dt:p:CVE-2": "HIGH"}
    seen = security_probe.update_seen({"dt:p:CVE-1": 0.0}, current, NOW, seeding=False)
    assert seen["dt:p:CVE-2"] == NOW
    assert not security_probe.overdue(current, seen, CONFIG, NOW + 59 * 60)
    assert list(security_probe.overdue(current, seen, CONFIG, NOW + 61 * 60)) == ["dt:p:CVE-2"]


def test_reattribution_of_a_known_fingerprint_is_not_new():
    seen = {"dt:p:CVE-1": NOW - 100 * HOUR}
    assert security_probe.update_seen(seen, {"dt:p:CVE-1": "HIGH"}, NOW, seeding=False) == seen


def test_filed_fingerprints_trust_rules():
    nodes = [
        issue("dt:p:CVE-1", state="CLOSED"),
        issue("dt:p:CVE-2", author="someone"),
        issue("dt:p:CVE-3", repo="other-org/x"),
    ]
    assert security_probe.filed_fingerprints(nodes, CONFIG) == {"dt:p:CVE-1"}


def test_detection_reports_missing_issues():
    due = {"dt:p:CVE-1": "a", "dt:p:CVE-2": "b"}
    result = security_probe.evaluate_detection(due, {"dt:p:CVE-1"})
    assert result.series == [({}, False)]
    assert result.failures == ["no issue: b"]
    assert security_probe.evaluate_detection(due, set(due)).series == [({}, True)]


def test_seen_store_round_trip(tmp_path):
    store = security_probe.SeenStore(str(tmp_path / "s" / "seen.json"))
    assert store.load() is None
    store.save({"dt:p:CVE-1": 1.5})
    assert store.load() == {"dt:p:CVE-1": 1.5}


# --- triage -------------------------------------------------------------------------


def test_triage_counts_only_issues_the_runner_takes():
    fp = "dt:p:CVE-1"
    nodes = [
        issue(fp),  # untriaged, 30h: fails
        issue(fp, comments=[triage_comment(fp)]),  # triaged
        issue(fp, age_h=10),  # too young
        issue(fp, labels=("security", "status:in-review")),  # skip label
        issue(fp, labels=("security", "drill")),  # drill
        issue(fp, private=False),  # public repository
        issue(fp, author="stranger"),  # untrusted
        issue(fp, comments=[triage_comment(fp, author="stranger")]),  # comment by someone else
        issue(fp, comments=[triage_comment("dt:p:CVE-9")]),  # another finding's marker
    ]
    result = security_probe.evaluate_triage(nodes, CONFIG, NOW)
    assert result.series == [({}, False)]
    assert len(result.failures) == 3


def test_triage_passes_when_all_triaged():
    fp = "dt:p:CVE-1"
    nodes = [issue(fp, comments=[triage_comment(fp)])]
    assert security_probe.evaluate_triage(nodes, CONFIG, NOW).series == [({}, True)]


# --- the probe ------------------------------------------------------------------------


class FakeDt:
    """In-memory Dtrack."""

    def __init__(self, projects, findings, *, broken=()):
        self._projects = projects
        self._findings = findings
        self._broken = set(broken)

    def projects(self):
        return self._projects

    def findings(self, uuid):
        if uuid in self._broken:
            raise security_probe.ProbeError("timeout")
        return self._findings.get(uuid, [])

    def newest_published(self, source, search=""):  # pylint: disable=unused-argument
        return "2026-12-03T01:00:00Z"


class FakeGitHub:
    """In-memory GitHub search."""

    def __init__(self, nodes, advisory="2026-12-03T01:00:00Z"):
        self.nodes = nodes
        self.queries = []
        self.advisory = advisory

    def search(self, query):
        self.queries.append(query)
        return self.nodes

    def missing_since(self, _dt_newest):
        if self.advisory is None:
            raise security_probe.ProbeError("GitHub unreadable")
        return self.advisory


def make_probe(tmp_path, dt, gh, now=NOW):
    store = security_probe.SeenStore(str(tmp_path / "seen.json"))
    return security_probe.SecurityProbe(CONFIG, dt, gh, seen=store, clock=lambda: now)


def test_probe_cycle_end_to_end(tmp_path):
    p = project("img/a")
    dt = FakeDt([p], {"uuid-img/a": [finding("CVE-1")]})
    gh = FakeGitHub([])
    first = make_probe(tmp_path, dt, gh).run_cycle()
    assert {name: r.series[0][1] for name, r in first.items() if name != "coverage"} == {
        "feed-nvd": True,
        "feed-ghsa": True,
        "detection": True,  # seeded
        "triage": True,
    }
    dt._findings["uuid-img/a"].append(finding("CVE-2"))
    make_probe(tmp_path, dt, gh).run_cycle()  # first sighting of CVE-2
    later = make_probe(tmp_path, dt, gh, now=NOW + 2 * HOUR).run_cycle()
    assert later["detection"].series == [({}, False)]
    assert "dt:img/a:CVE-2" in later["detection"].failures[0]
    gh.nodes = [issue("dt:img/a:CVE-2", state="CLOSED")]
    assert make_probe(tmp_path, dt, gh, now=NOW + 2 * HOUR).run_cycle()["detection"].series == [({}, True)]


def test_unreadable_project_fails_detection_closed(tmp_path):
    p = project("img/a")
    probe = make_probe(tmp_path, FakeDt([p], {}, broken={"uuid-img/a"}), FakeGitHub([]))
    result = probe.run_cycle()["detection"]
    assert result.series == [({}, False)]
    assert "img/a" in result.failures[0]


def test_render_and_staleness(tmp_path, monkeypatch):
    probe = make_probe(tmp_path, FakeDt([project("img/a")], {}), FakeGitHub([]))
    assert probe.render("coverage") is None
    probe.record(probe.run_cycle())
    assert 'probe_success{project="img/a"} 1' in probe.render("coverage")
    assert "probe_success 1" in probe.render("triage")
    real = time.monotonic
    monkeypatch.setattr(security_probe.time, "monotonic", lambda: real() + CONFIG.stale_after + 1)
    assert 'probe_success{project="img/a"} 0' in probe.render("coverage")


def test_label_values_are_escaped():
    assert security_probe._escape('a"b\\c') == 'a\\"b\\\\c'


def test_the_ghsa_feed_fails_closed_when_github_cannot_be_read(tmp_path):
    probe = make_probe(tmp_path, FakeDt([project("img/a")], {}), FakeGitHub([], advisory=None))
    result = probe.run_cycle()["feed-ghsa"]
    assert result.series == [({}, False)] and "GitHub unreadable" in result.failures[0]


# --- package issues (homelabia#575) ---------------------------------------------------


def test_advisory_hash_vector_shared_with_the_other_implementations():
    # The same vector is asserted in sbom-scanner and security_triage.py.
    assert security_probe.advisory_hash(["dt:p:CVE-2", "dt:p:CVE-1"]) == "839a826b768e"


def test_package_issue_files_every_listed_advisory():
    parsed = security_probe.finding_issue(package_body(["dt:p:CVE-1", "dt:p:CVE-2"]))
    assert parsed.package
    assert parsed.fingerprints == {"dt:p:CVE-1", "dt:p:CVE-2"}
    assert parsed.key == "dt-pkg:p:tar@7.5.22:839a826b768e"
    nodes = [package_issue(["dt:p:CVE-1", "dt:p:CVE-2"]), issue("dt:p:CVE-3")]
    assert security_probe.filed_fingerprints(nodes, CONFIG) == {"dt:p:CVE-1", "dt:p:CVE-2", "dt:p:CVE-3"}


def test_package_issue_allows_an_absent_line_between():
    parsed = security_probe.finding_issue(package_body(["dt:p:CVE-1"], absent=True))
    assert parsed.fingerprints == {"dt:p:CVE-1"}


def test_advisory_line_counts_only_directly_above_the_key():
    body = "<!-- dt-advisories: dt:p:CVE-1 -->\ntext\n<!-- dt-pkg:p:tar@1 -->"
    assert security_probe.finding_issue(body) is None
    assert security_probe.finding_issue("<!-- dt-advisories: dt:p:CVE-1 -->") is None


def test_package_issue_triage_needs_the_current_advisory_hash():
    fps = ["dt:p:CVE-1", "dt:p:CVE-2"]
    current = "dt-pkg:p:tar@7.5.22:839a826b768e"
    stale = "dt-pkg:p:tar@7.5.22:" + security_probe.advisory_hash(["dt:p:CVE-1"])
    ok = [package_issue(fps, comments=[triage_comment(current)])]
    assert security_probe.evaluate_triage(ok, CONFIG, NOW).series == [({}, True)]
    old = [package_issue(fps, comments=[triage_comment(stale)])]
    assert security_probe.evaluate_triage(old, CONFIG, NOW).series == [({}, False)]


def test_an_added_advisory_restarts_the_triage_clock():
    fps = ["dt:p:CVE-1", "dt:p:CVE-2"]
    young = [package_issue(fps, age_h=100, comments=[added_comment(2)])]
    assert security_probe.evaluate_triage(young, CONFIG, NOW).series == [({}, True)]
    due = [package_issue(fps, age_h=100, comments=[added_comment(30)])]
    assert security_probe.evaluate_triage(due, CONFIG, NOW).series == [({}, False)]
    stranger = [package_issue(fps, age_h=100, comments=[added_comment(2, author="stranger")])]
    assert security_probe.evaluate_triage(stranger, CONFIG, NOW).series == [({}, False)]


def test_listen_defaults_to_localhost_and_can_be_widened():
    site = ["--dt-url", "https://dt.example", "--owner", "example-org"]
    assert security_probe.parse_args(site)[0].listen == "127.0.0.1"
    assert security_probe.parse_args([*site, "--listen", "0.0.0.0"])[0].listen == "0.0.0.0"  # noqa: S104


@pytest.mark.parametrize("missing", ["--dt-url", "--owner"])
def test_site_settings_are_required(missing, capsys):
    # The plugin ships no site's addresses or owner, so the probe refuses to guess them.
    args = {"--dt-url": "https://dt.example", "--owner": "example-org"}
    del args[missing]
    with pytest.raises(SystemExit):
        security_probe.parse_args([item for pair in args.items() for item in pair])
    assert missing in capsys.readouterr().err
