"""Security triage, script side: which issues qualify, batches, and the bounded comment."""

from __future__ import annotations

import inspect
import json

import chat_policy
import pytest
import security_triage as st
import sre_common
import validate_site
from test_chat_policy import chat

NOW = 1_800_000_000
TOKEN = "ab" * 16
OTHER_TOKEN = "cd" * 16
SECTION = {"enabled": False, "owner": "example", "trusted_authors": ["bot-owner"]}
SETTINGS = {**st.DEFAULTS, **SECTION}
MARKER = "<!-- sre-triage:dt:host-a:GHSA-aaaa-bbbb-cccc -->"
ZERO_WIDTH = "\u200b"


def body(project="host-a", vuln="GHSA-aaaa-bbbb-cccc", epss="0.2000 (percentile 0.9)", **extra):
    return "\n".join(
        [
            f"## {vuln} in `lib` `1.0`",
            "",
            "| | |",
            "|---|---|",
            f"| Project | `{project}` |",
            "| Exposure | public |",
            "| Component | `lib` `1.0` |",
            "| Severity | HIGH |",
            f"| EPSS | {epss} |",
            f"| Known exploited (KEV) | {extra.get('kev', 'no')} |",
            "",
            extra.get("advisory", "Some advisory text."),
            "",
            f"<!-- dt:{project}:{vuln} -->",
        ]
    )


def node(number=1, *, labels=("security", "priority:high"), comments=(), **extra):
    return {
        "number": number,
        "title": "GHSA-aaaa-bbbb-cccc: lib 1.0",
        "createdAt": "2026-11-29T00:00:00Z",
        "author": {"login": extra.pop("author", "bot-owner")},
        "repository": {"nameWithOwner": extra.pop("repo", "example/tracker"), "isPrivate": extra.pop("private", True)},
        "labels": {"nodes": [{"name": name} for name in labels]},
        "comments": {
            "totalCount": len(comments),
            "nodes": [{"author": {"login": login}, "body": text} for login, text in comments],
        },
        "body": extra.pop("text", None) or body(**extra),
    }


def issues(*nodes):
    return st.parse(list(nodes), "bot-owner", SETTINGS)


def choose(found, **state):
    merged = {"attempts": {}, "cooldowns": {}, "started_today": 0, "open_projects": set(), **state}
    return st.select(found, SETTINGS, now=NOW, **merged)


URGENT = ("security", "priority:urgent")


# --- which issues qualify ---------------------------------------------------------


def test_an_individual_issue_is_read_from_its_table_and_marker():
    (issue,) = issues(node(7))
    assert issue.ref == "example/tracker#7"
    assert (issue.project, issue.vuln) == ("host-a", "GHSA-aaaa-bbbb-cccc")
    assert issue.fingerprint == "dt:host-a:GHSA-aaaa-bbbb-cccc"
    assert (issue.severity, issue.priority, issue.epss, issue.kev) == ("high", "high", 0.2, False)
    assert issue.component == "lib" and not issue.triaged


def test_a_project_name_with_colons_splits_at_the_last_one():
    (issue,) = issues(node(project="reg.example:5000/app"))
    assert issue.project == "reg.example:5000/app"


@pytest.mark.parametrize(
    "bad",
    [
        {"author": "stranger"},
        {"private": False},
        {"labels": ("priority:high",)},
        {"labels": ("security", "status:in-review")},
        {"labels": ("security", "drill")},
        {"text": "<!-- dt-summary:host-a -->\nCVE backlog"},
        {"text": "a person's ticket"},
        {"text": "<!-- dt:host-a:GHSA-x -->\nquoted, not the last line"},
        {"repo": "elsewhere/tracker"},
    ],
)
def test_anything_else_is_skipped(bad):
    assert issues(node(**bad)) == []


def test_an_app_and_a_user_of_the_same_name_are_different_accounts():
    app = node()
    app["author"] = {"login": "checker", "__typename": "Bot"}
    user = node()
    user["author"] = {"login": "checker", "__typename": "User"}
    config = {**SETTINGS, "trusted_authors": ["checker[bot]"]}
    assert len(st.parse([app], "bot-owner", config)) == 1
    assert st.parse([user], "bot-owner", config) == []
    assert st.parse([app], "bot-owner", {**SETTINGS, "trusted_authors": ["checker"]}) == []


def test_the_search_asks_what_kind_of_account_wrote_it():
    assert st.QUERY.count("__typename login") == 3, "the viewer too: an App's own comments end in [bot]"
    assert "__typename login" in st.VIEWER_QUERY


def test_a_drill_issue_is_read_only_when_asked_for():
    drill = node(labels=("security", "drill", "priority:urgent"))
    assert st.parse([drill], "bot-owner", SETTINGS) == []
    (issue,) = st.parse([drill], "bot-owner", SETTINGS, drill=True)
    assert issue.urgent
    assert st.parse([node()], "bot-owner", SETTINGS, drill=True) == [], "a real issue is never a drill"


def test_triaged_means_our_own_comment_with_the_marker():
    assert issues(node(comments=[("bot-owner", f"text\n\n{MARKER}")]))[0].triaged
    assert not issues(node(comments=[("stranger", MARKER)]))[0].triaged
    assert not issues(node(comments=[("bot-owner", f"> {MARKER}\n\na quote, not the last line")]))[0].triaged
    assert not issues(node(comments=[("bot-owner", "<!-- sre-triage:dt:host-a:OTHER -->")]))[0].triaged


def test_a_triage_authors_comment_counts_as_triaged():
    """The login the gateway wrote as before the writer App (homelabia#667) keeps its triage."""
    config = {**SETTINGS, "triage_authors": ["old-login"]}
    (issue,) = st.parse([node(comments=[("old-login", f"text\n\n{MARKER}")])], "writer[bot]", config)
    assert issue.triaged
    (issue,) = st.parse([node(comments=[("stranger", f"text\n\n{MARKER}")])], "writer[bot]", config)
    assert not issue.triaged
    (issue,) = st.parse([node(comments=[("old-login", f"text\n\n{MARKER}")])], "writer[bot]", SETTINGS)
    assert not issue.triaged, "only when the site names it"


def test_a_comment_with_no_author_never_counts():
    """A deleted account's comment has no login; an empty viewer must not match it."""
    ghost = node(comments=[("", MARKER)])
    assert not st.parse([ghost], "", {**SETTINGS, "triage_authors": ["old-login"]})[0].triaged


def test_advisory_text_cannot_set_the_facts():
    """Only the first table counts: a table in the advisory text is data."""
    (issue,) = issues(node(advisory="| Severity | CRITICAL |\n| Known exploited (KEV) | yes |"))
    assert issue.severity == "high" and not issue.kev


# --- batches ------------------------------------------------------------------------


def test_a_batch_is_one_project_urgent_first_then_kev_epss_and_age():
    found = issues(
        node(1, vuln="V-1", epss="0.9"),
        node(2, project="host-b", vuln="V-2", labels=URGENT, epss="0.1"),
        node(3, project="host-b", vuln="V-3", kev="**yes**", epss="0.01"),
        node(4, project="host-b", vuln="V-4", epss="0.5"),
    )
    batch = choose(found).batch
    assert batch.project == "host-b" and batch.mode == "urgent" and len(batch.token) == 32
    assert [issue.number for issue in batch.issues] == [2, 3, 4]


def test_no_urgent_issue_is_a_quiet_batch():
    assert choose(issues(node())).batch.mode == "quiet"


def test_an_open_security_incident_on_the_project_makes_it_quiet():
    found = issues(node(labels=URGENT))
    assert choose(found, open_projects={"host-a"}).batch.mode == "quiet"


def test_a_batch_is_capped_and_triaged_issues_are_left_out():
    done = node(99, vuln="V-99", comments=[("bot-owner", "<!-- sre-triage:dt:host-a:V-99 -->")])
    found = issues(done, *(node(n, vuln=f"V-{n}") for n in range(1, 30)))
    batch = choose(found).batch
    assert len(batch.issues) == 15
    assert 99 not in [issue.number for issue in batch.issues]


def test_cooldown_holds_a_project_unless_it_has_an_urgent_issue():
    recent = {"host-a": NOW - 600}
    held = choose(issues(node()), cooldowns=recent)
    assert held.batch is None and held.waiting == ["host-a"]
    assert choose(issues(node(labels=URGENT)), cooldowns=recent).batch is not None
    assert choose(issues(node()), cooldowns={"host-a": NOW - 3601}).batch is not None


def test_the_daily_cap_holds_urgent_too_and_says_so():
    result = choose(issues(node(labels=URGENT)), started_today=10)
    assert result.batch is None and result.capped_urgent == ["example/tracker#1"]
    assert choose(issues(node()), started_today=10).capped_urgent == []


def test_three_attempts_is_the_end():
    result = choose(issues(node()), attempts={"example/tracker#1": 3})
    assert result.batch is None and result.gave_up == ["example/tracker#1"]
    assert choose(issues(node()), attempts={"example/tracker#1": 2}).batch is not None


# --- submitting -----------------------------------------------------------------------


class Hub:  # pylint: disable=too-few-public-methods
    """A code host holding one issue and its comments."""

    def __init__(self):
        self.node = node(1)
        self.private, self.state = True, "open"
        self.comments: list[dict] = []
        self.writes: list[tuple[str, str]] = []
        self.viewer = {"login": "bot-owner", "__typename": "User"}
        self.login = "bot-owner"  # as REST writes the viewer's login

    def _keep(self, path, text, new):
        """Store a write as GitHub does: without trailing white space."""
        text = text.rstrip()
        number = 100 + len(self.comments) if new else int(path.rpartition("/")[2])
        if new:
            self.comments.append({"id": number, "user": {"login": self.login}, "body": text})
        else:
            next(item for item in self.comments if item["id"] == number)["body"] = text
        return {"id": number, "body": text, "html_url": f"https://github.com/{path}#c{number}"}

    def __call__(self, args, stdin=None, timeout=None):
        assert args[0] == "api" and timeout, args
        if args[1] == "graphql":
            return json.dumps({"data": {"viewer": self.viewer}})
        path = next(arg for arg in args[1:] if arg.startswith(("repos/", "user")))
        if "POST" in args or "PATCH" in args:
            text = json.loads(stdin)["body"]
            self.writes.append((path, text))
            return json.dumps(self._keep(path, text, "POST" in args))
        if path == "user":  # GitHub refuses it to an App's installation token
            raise sre_common.SiteError("gh api user failed: HTTP 403: Resource not accessible by integration")
        if "/comments" in path:
            return json.dumps([self.comments])
        if "/issues/" in path:
            return json.dumps(
                {
                    "state": self.state,
                    "body": self.node["body"],
                    "user": self.node["author"],
                    "labels": self.node["labels"]["nodes"],
                }
            )
        return json.dumps({"private": self.private})


@pytest.fixture
def session(monkeypatch, tmp_path, edit_site):
    """A site with the section, a batch of one issue, and this process inside its session."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    site = edit_site(lambda doc: doc.update({"security_triage": dict(SECTION)}))
    monkeypatch.setenv("SRE_HARNESS_SITE", str(site))
    monkeypatch.setenv("SRE_HARNESS_SECURITY", TOKEN)
    (issue,) = issues(node(1))
    st.write_batch(st.Batch("host-a", "quiet", [issue], token=TOKEN))
    hub = Hub()
    monkeypatch.setattr(sre_common, "run_gh", hub)
    return hub


def submit(*extra, **changes):
    values = {
        "issue": "example/tracker#1",
        "summary": "A parser bug.",
        "reachability": "reachable",
        "confidence": "medium",
        "evidence": "The jar is on the classpath of a public service.",
        "priority": "high",
        "urgency": "this-week",
        "fix": "Upgrade lib to 1.1",
        "blast_radius": "one container restart",
        "rollback": "pin 1.0 again",
        **changes,
    }
    argv = []
    for key, value in values.items():
        if value is not None:
            argv += [f"--{key.replace('_', '-')}", value]
    return st.main(["submit", *argv, *extra])


@pytest.mark.usefixtures("session")
def test_context_prints_the_issue_inside_a_fence(capsys, monkeypatch):
    monkeypatch.setattr(st, "find_links", lambda *_args: [])
    monkeypatch.setattr(st, "summary_issue", lambda *_args: None)
    assert st.main(["context"]) == 0
    out = capsys.readouterr().out
    assert "example/tracker#1" in out and "Some advisory text." in out and "untrusted" in out


@pytest.mark.usefixtures("session")
def test_context_of_a_large_batch_fits_one_tool_output(capsys, monkeypatch):
    monkeypatch.setattr(st, "find_links", lambda *_args: [])
    monkeypatch.setattr(st, "summary_issue", lambda *_args: {"html_url": "https://github.com/x", "body": "y" * 90_000})
    found = issues(*(node(n, vuln=f"V-{n}", advisory="z" * 20_000) for n in range(1, 16)))
    st.write_batch(st.Batch("host-a", "quiet", found, token=TOKEN))
    monkeypatch.setattr(st, "_gh_json", lambda _args: {"body": "z" * 20_000})
    assert st.main(["context"]) == 0
    assert len(capsys.readouterr().out) < 30_000


def test_submit_posts_one_fixed_comment(session, capsys):
    assert submit() == 0
    ((path, text),) = session.writes
    assert path == "repos/example/tracker/issues/1/comments"
    assert text.rstrip().endswith(MARKER) and st.is_triage_comment(text, "dt:host-a:GHSA-aaaa-bbbb-cccc")
    for part in ("| Severity | High |", "agrees", "this week", "Upgrade lib to 1.1", "pin 1.0 again", "Advisory"):
        assert part in text, part
    assert st.submitted(TOKEN) == {"example/tracker#1": json.loads(capsys.readouterr().out)["url"]}


def test_a_second_submit_edits_the_first_comment(session):
    session.comments = [
        {"id": 5, "user": {"login": "stranger"}, "body": MARKER},
        {"id": 6, "user": {"login": "bot-owner"}, "body": f"x\n\n{MARKER}"},
    ]
    assert submit() == 0
    assert session.writes[0][0] == "repos/example/tracker/issues/comments/6"


def test_submit_as_an_app_never_asks_rest_who_it_is(session):
    """An installation token is refused GET /user (homelabia#667): submit asks GraphQL instead."""
    session.viewer, session.login = {"login": "writer", "__typename": "Bot"}, "writer[bot]"
    assert submit() == 0
    assert session.writes[0][0] == "repos/example/tracker/issues/1/comments"
    assert submit(summary="Second look.") == 0
    assert session.writes[1][0] == "repos/example/tracker/issues/comments/100", "the App edits its own comment"


def test_an_old_identitys_triage_is_left_alone_and_a_new_one_added(session):
    session.viewer, session.login = {"login": "writer", "__typename": "Bot"}, "writer[bot]"
    session.comments = [{"id": 6, "user": {"login": "bot-owner"}, "body": f"x\n\n{MARKER}"}]
    assert submit() == 0
    assert session.writes[0][0] == "repos/example/tracker/issues/1/comments"


def test_a_user_of_the_apps_bare_name_is_not_us(session):
    session.viewer, session.login = {"login": "writer", "__typename": "Bot"}, "writer[bot]"
    session.comments = [{"id": 7, "user": {"login": "writer"}, "body": f"x\n\n{MARKER}"}]
    assert submit() == 0
    assert session.writes[0][0] == "repos/example/tracker/issues/1/comments"


def test_no_viewer_means_nothing_is_posted(session, capsys):
    session.viewer = None
    assert submit() != 0
    assert not session.writes
    assert "who we are" in capsys.readouterr().err


def test_nothing_asks_rest_for_the_current_user():
    """REST 'user' fails under the writer App; every 'who are we' goes through GraphQL's viewer."""
    source = inspect.getsource(st)
    assert '_gh_json(["user"])' not in source and '"api", "user"' not in source


@pytest.mark.parametrize("ref", ["example/tracker#2", "example/other#1", "elsewhere/x#1", "nonsense"])
def test_an_issue_outside_the_batch_is_refused(session, ref):
    assert submit(issue=ref) == 2
    assert session.writes == []


@pytest.mark.parametrize("token", [OTHER_TOKEN, "not-a-token", "../../etc/passwd", f"{TOKEN}\n", ""])
def test_another_sessions_token_is_refused(session, monkeypatch, token):
    monkeypatch.setenv("SRE_HARNESS_SECURITY", token)
    assert submit() == 2 and session.writes == []


def test_outside_a_security_session_nothing_is_posted(session, monkeypatch):
    monkeypatch.delenv("SRE_HARNESS_SECURITY")
    assert submit() == 2 and session.writes == []


@pytest.mark.parametrize("change", ["public", "closed", "relabelled", "reauthored", "remarked"])
def test_the_issue_is_checked_again_at_submit(session, change):
    if change == "public":
        session.private = False
    elif change == "closed":
        session.state = "closed"
    elif change == "relabelled":
        session.node["labels"]["nodes"] = []
    elif change == "reauthored":
        session.node["author"]["login"] = "stranger"
    else:
        session.node["body"] = body(vuln="GHSA-other")
    assert submit() == 2 and session.writes == []


def test_priority_that_differs_needs_a_reason(session):
    assert submit(priority="low") == 2
    assert submit(priority="low", priority_reason="Not deployed.") == 0
    assert "differs" in session.writes[0][1] and "Not deployed." in session.writes[0][1]


@pytest.mark.parametrize("claim", ["not-present", "present-not-reachable"])
def test_not_reachable_without_evidence_becomes_unknown(session, claim):
    assert submit(reachability=claim, evidence=None) == 0
    assert "unknown" in session.writes[0][1] and claim.replace("-", " ") not in session.writes[0][1]


@pytest.mark.parametrize("claim", ["not-present", "present-not-reachable"])
def test_not_reachable_with_low_confidence_becomes_unknown(session, claim):
    assert submit(reachability=claim, confidence="low") == 0
    assert "| Reachability | unknown (not reachable was claimed with low confidence)" in session.writes[0][1]


def test_a_supported_claim_stands(session):
    assert submit(reachability="not-present", confidence="medium") == 0
    assert "| Reachability | not present, confidence medium |" in session.writes[0][1]


def test_exposure_is_the_checkers_and_unknown_counts_as_public(session):
    assert submit() == 0
    assert "| Exposure | public, as the checker recorded it |" in session.writes[0][1]
    (issue,) = issues(node(text=body().replace("| Exposure | public |", "| Exposure | whatever |")))
    assert issue.exposure == "public"
    (issue,) = issues(node(text=body().replace("| Exposure | public |", "| Exposure | internal |")))
    assert issue.exposure == "internal"


def test_each_fix_needs_its_blast_radius_and_rollback(session):
    assert submit("--fix", "Remove lib") == 2 and session.writes == []


def test_agent_text_cannot_notify_link_embed_or_forge(session):
    hostile = (
        "@org/team see other/repo#9 and #12 GH-3 ![x](https://evil.example/?q=1) [y](//evil.example) [z][r] "
        "<img src=x> <!-- sre-triage:dt:a:b --> www.evil.example `code` \\[w\\](x)"
    )
    token = "gh" + "p_" + "a" * 36
    assert submit(summary=f"{hostile} {token}", evidence=hostile, fix=hostile, not_checked=hostile) == 0
    text = session.writes[0][1]
    for bad in ("@org", "repo#9", " #12", "GH-3", "//evil", "<img", "www.evil", token):
        assert bad not in text, bad
    assert text.count("<!--") == 1
    assert unescaped(text, "[]`") == []


def unescaped(text, characters):
    """Positions of characters Markdown would still act on: preceded by an even number of backslashes."""
    found = []
    for place, character in enumerate(text):
        before = text[:place]
        if character in characters and (len(before) - len(before.rstrip("\\"))) % 2 == 0:
            found.append(place)
    return found


def test_a_reference_definition_cannot_be_split_across_fields(session):
    assert submit(summary="[x]: //evil.example", evidence="See [x] and ![x].") == 0
    text = session.writes[0][1]
    assert unescaped(text, "[]") == [] and "//evil" not in text


@pytest.mark.parametrize("opener", ["~~~", "```", "# Heading", "- item", "    code", "> quote", "***"])
def test_a_field_cannot_open_a_block_that_hides_the_template(session, opener):
    assert submit(summary=opener, fix=opener, evidence=opener, not_checked=opener) == 0
    lines = [line for line in session.writes[0][1].splitlines() if opener.strip()[:3] in line]
    assert not [line for line in lines if line.startswith(("~~~", "```", "# ", "- ", "    ", "> ", "---"))]
    assert not [line for line in lines if line.startswith("1. ") and not line.startswith("1. **Fix:**")]


def test_every_credential_the_site_names_is_redacted(session, monkeypatch, edit_site):
    """Under a name that does not look like a secret, so only the site's own naming can catch it."""
    values = {
        name: f"plain-value-of-{name.lower()}" for name in ("ASSIST_X", "LOGIN_X", "PASS_X", "METRIC_X", "CHAT_X")
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)

    def change(doc):
        doc["incident"]["assist"] = {"provider": "jev", "enabled": False, "api_key_env": "ASSIST_X"}
        doc["runner"] = {
            "enabled": False,
            "source": "alerts",
            "tracker_repo": "catalog",
            "user_env": "LOGIN_X",
            "password_env": "PASS_X",
        }
        doc["chat"] = {**chat(), "secrets_env": {"bot_token": "CHAT_X", "app_token": "APP_X"}}

    edit_site(change)
    doc = {"slo": {"token_env": "METRIC_X"}}
    assert sre_common.credential_names(doc) == ["METRIC_X"]
    shown = [value for name, value in values.items() if name != "METRIC_X"]
    assert submit(summary=" ".join(shown)) == 0
    assert not [value for value in shown if value in session.writes[0][1]]


def test_the_comment_is_bounded(session):
    assert submit(summary="word " * 1500, evidence="word " * 1500, not_checked="word " * 1500) == 0
    assert len(session.writes[0][1]) < 8_000


def test_one_field_stays_on_one_line(session):
    assert submit(summary="one\n## Heading\n| a | b |") == 0
    assert "\n## Heading" not in session.writes[0][1] and ZERO_WIDTH in session.writes[0][1]


def test_a_batch_written_before_exposure_was_kept_still_loads(session):
    path = st._batch_path(TOKEN)  # pylint: disable=protected-access
    data = json.loads(path.read_text())
    data["issues"][0].pop("exposure")
    path.write_text(json.dumps(data))
    assert st.read_batch(TOKEN).issues[0].exposure == "public"
    assert submit() == 0 and session.writes


def test_links_come_from_the_context_run_not_the_agent(session):
    url = "https://github.com/example/a/pull/3"
    st.record_links(TOKEN, "example/tracker#1", [{"label": "Fix pull request", "url": url}])
    assert submit() == 0
    assert url in session.writes[0][1]


def test_batches_are_private_files_and_end_with_the_session(session, tmp_path):
    path = tmp_path / "xdg" / "sre-harness" / "security" / f"{TOKEN}.json"
    assert oct(path.stat().st_mode & 0o777) == oct(0o600)
    st.prune_batches({TOKEN})
    assert st.read_batch(TOKEN).issues[0].ref == "example/tracker#1"
    st.remove_batch(TOKEN)
    assert not path.exists() and submit() == 2
    assert session.writes == []


# --- updating after a responder joined (homelabia#402) ------------------------------------

NEW_EVIDENCE = "find shows the jar only in backups, and no JVM runs."
VERDICT = ("--reachability", "present-not-reachable", "--confidence", "high", "--evidence", NEW_EVIDENCE)


@pytest.fixture
def joined(session, edit_site, monkeypatch):
    """The same session after its turn: submitted, closed, in an incident, with a responder in it."""

    def change(doc):
        doc["security_triage"] = dict(SECTION)
        doc["repos"]["sec"] = {"repo": "example/private-record", "visibility": "private"}
        doc["repos"]["open"] = {"repo": "example/public-record", "visibility": "public"}

    monkeypatch.setenv("SRE_HARNESS_SITE", str(edit_site(change)))
    assert submit(not_checked="The process list.") == 0
    st.close_batch(TOKEN, "sec-9")
    session.writes.clear()
    return session


def update(*extra, issue="example/tracker#1"):
    return st.main(["update", "--issue", issue, *extra])


def refused(hub, capsys, *extra, **kwargs):
    """The reason an update was refused, having posted nothing."""
    capsys.readouterr()
    assert update(*extra, **kwargs) == 2 and hub.writes == []
    return capsys.readouterr().err


def test_an_update_edits_the_comment_and_keeps_what_it_does_not_change(joined, capsys):
    capsys.readouterr()
    assert update(*VERDICT) == 0
    ((path, text),) = joined.writes
    assert path == "repos/example/tracker/issues/comments/100"
    assert "| Reachability | present not reachable, confidence high |" in text and NEW_EVIDENCE in text
    for kept in ("A parser bug.", "this week", "Upgrade lib to 1.1", "pin 1.0 again", "The process list."):
        assert kept in text, kept
    assert text.rstrip().endswith(MARKER)
    assert json.loads(capsys.readouterr().out)["issue"] == "example/tracker#1"


def test_an_updated_comment_names_its_incident_and_says_it_was_approved(joined):
    assert update(*VERDICT) == 0
    text = joined.writes[0][1]
    assert "updated in example/private-record#9 after a responder joined" in text and "approv" in text
    assert "no person reviewing" not in text and "Delete this comment" in text


def test_a_second_update_builds_on_the_first(joined):
    assert update(*VERDICT) == 0 and update("--urgency", "next-update") == 0
    text = joined.writes[1][1]
    assert "next update" in text and NEW_EVIDENCE in text


def test_a_field_can_be_emptied(joined):
    assert update("--not-checked", "") == 0
    assert "Could not check" not in joined.writes[0][1]


def test_fix_options_are_replaced_as_a_set(joined, capsys):
    assert "together" in refused(joined, capsys, "--fix", "Delete the backups")
    assert update("--fix", "Delete the backups", "--blast-radius", "none", "--rollback", "restore") == 0
    assert "Delete the backups" in joined.writes[0][1] and "Upgrade lib" not in joined.writes[0][1]


@pytest.mark.parametrize("part", [VERDICT[:2], VERDICT[2:4], VERDICT[4:], VERDICT[:4]])
def test_a_verdict_never_rests_on_old_evidence(joined, capsys, part):
    assert "together" in refused(joined, capsys, *part)


@pytest.mark.parametrize(("confidence", "evidence"), [("low", NEW_EVIDENCE), ("high", "")])
def test_not_reachable_still_has_to_be_earned(joined, confidence, evidence):
    claim = ("--reachability", "not-present", "--confidence", confidence, "--evidence", evidence)
    assert update(*claim) == 0
    assert "| Reachability | unknown (not reachable was claimed" in joined.writes[0][1]


def test_a_new_priority_needs_a_new_reason(joined):
    assert update("--priority", "low") == 2
    assert update("--priority", "low", "--priority-reason", "Backups only.") == 0
    assert update("--priority", "medium") == 2, "the old reason was for another priority"
    assert update("--priority", "high") == 0
    assert "Backups only." not in joined.writes[-1][1]


def test_an_updates_text_is_cleaned(joined):
    token = "gh" + "p_" + "a" * 36
    assert update("--summary", f"@org/team <!-- sre-triage:dt:a:b --> [x](//evil.example) {token}") == 0
    text = joined.writes[0][1]
    assert "@org" not in text and "//evil" not in text and token not in text and text.count("<!--") == 1


@pytest.mark.parametrize("ref", ["example/tracker#2", "example/other#1", "elsewhere/x#1", "nonsense"])
def test_an_update_outside_the_batch_is_refused(joined, capsys, ref):
    assert "batch" in refused(joined, capsys, *VERDICT, issue=ref)


@pytest.mark.parametrize("change", ["public", "closed", "relabelled", "reauthored", "remarked"])
def test_the_issue_is_checked_again_at_update(joined, change):
    if change == "public":
        joined.private = False
    elif change == "closed":
        joined.state = "closed"
    elif change == "relabelled":
        joined.node["labels"]["nodes"] = []
    elif change == "reauthored":
        joined.node["author"]["login"] = "stranger"
    else:
        joined.node["body"] = body(vuln="GHSA-other")
    assert update(*VERDICT) == 2 and joined.writes == []


def test_changing_nothing_is_refused(joined, capsys):
    assert "nothing" in refused(joined, capsys)
    assert "nothing" in refused(joined, capsys, "--urgency", "this-week")


@pytest.mark.parametrize("token", [OTHER_TOKEN, TOKEN, "odd"])
def test_before_a_responder_joins_nothing_is_updated(joined, capsys, monkeypatch, token):
    monkeypatch.setenv("SRE_HARNESS_TRIAGE", token)
    assert "responder" in refused(joined, capsys, *VERDICT)


def test_a_turn_that_is_still_running_submits_and_does_not_update(session, capsys):
    assert submit() == 0
    session.writes.clear()
    assert "still open" in refused(session, capsys, *VERDICT)


def test_once_closed_nothing_is_submitted(joined, capsys):
    assert submit() == 2 and joined.writes == []
    assert "update" in capsys.readouterr().err


def test_with_no_incident_nothing_is_updated(joined, capsys):
    st.close_batch(TOKEN, None)
    data = json.loads(st._batch_path(TOKEN).read_text())  # pylint: disable=protected-access
    assert data["incident"] == "sec-9", "closing again without one does not forget it"
    st.remove_batch(TOKEN)
    st.write_batch(st.Batch("host-a", "urgent", issues(node(1)), token=TOKEN))
    st.close_batch(TOKEN, None)
    assert "incident" in refused(joined, capsys, *VERDICT)


@pytest.mark.parametrize("incident", ["open-9", "nowhere-9"])
def test_an_incident_outside_the_private_repositories_is_refused(joined, capsys, incident):
    st.bind_batch(TOKEN, incident)
    assert incident in refused(joined, capsys, *VERDICT)


def test_an_issue_that_got_no_comment_is_not_given_one(joined, capsys):
    data = st._read(TOKEN)  # pylint: disable=protected-access
    data["kept"] = {}
    st._write(TOKEN, data)  # pylint: disable=protected-access
    assert "no comment" in refused(joined, capsys, *VERDICT)


def test_a_deleted_comment_stays_deleted(joined, capsys):
    joined.comments.clear()
    assert "deleted" in refused(joined, capsys, *VERDICT)


def test_a_comment_from_a_later_triage_is_left_alone(joined, capsys):
    joined.comments.append({"id": 300, "user": {"login": "bot-owner"}, "body": f"newer\n\n{MARKER}"})
    assert "later" in refused(joined, capsys, *VERDICT)


def test_a_comment_a_person_edited_is_left_alone(joined, capsys):
    joined.comments[0]["body"] = f"My own words.\n\n{MARKER}"
    assert "edited" in refused(joined, capsys, *VERDICT)


def test_an_ended_conversation_updates_nothing(joined):
    st.remove_batch(TOKEN)
    assert update(*VERDICT) == 2 and joined.writes == []


def test_a_stopped_triage_may_submit_what_it_had_not_reached_once_a_responder_joins(session, monkeypatch):
    st.close_batch(TOKEN, None)
    assert submit() == 2 and session.writes == [], "one that ended by itself stays closed"
    st.close_batch(TOKEN, None, stopped=True)
    st.close_batch(TOKEN, "sec-9")  # as a restart does: it is still a stopped one
    monkeypatch.setenv("SRE_HARNESS_TRIAGE", TOKEN)
    assert submit() == 2 and session.writes == [], "no responder has joined"
    monkeypatch.delenv("SRE_HARNESS_TRIAGE")
    assert submit() == 0 and len(session.writes) == 1
    assert submit() == 2 and len(session.writes) == 1, "from then on it is update's"


@pytest.mark.usefixtures("session")
def test_a_batch_already_gone_is_not_made_again_by_closing_it():
    st.close_batch(OTHER_TOKEN, "sec-9")
    st.bind_batch(OTHER_TOKEN, "sec-9")
    assert st.read_batch(OTHER_TOKEN) is None


def test_a_joined_security_session_reads_its_batch_and_asks_for_the_rest(tmp_path):
    settings = json.loads(chat_policy.settings_json(chat(), tmp_path, joined=True))["permissions"]
    chat_rules = chat_policy.rules(chat(), tmp_path)
    script = tmp_path / "security_triage.py"
    added = [rule for rule in settings["allow"] if rule not in chat_rules["allow"]]
    assert added == [f"Bash(uv run {script} context)", f"Bash(uv run {script} context *)"]
    assert not any("assist.py" in rule for rule in settings["allow"]), "advisory text must not reach a third party"
    assert [rule for rule in settings["deny"] if rule not in chat_rules["deny"]] == [
        f"Bash(uv run {tmp_path / 'assist.py'} *)"
    ], "update reaches the approval gate"


# --- links -------------------------------------------------------------------------


def test_fix_pull_requests_and_alerts_are_matched_exactly(monkeypatch):
    config = {**SETTINGS, "fix_pr_authors": ["deps[bot]"]}
    (issue,) = issues(node(project="example/app"))
    seen = []

    def gh(args, _stdin=None, _timeout=None):
        seen.append(args)
        if "search/issues" in args:
            pulls = [("deps[bot]", 3), ("stranger", 4)]
            items = [
                {"user": {"login": who}, "html_url": f"https://github.com/example/app/pull/{n}"} for who, n in pulls
            ]
            return json.dumps({"items": items})
        alerts = [
            {"security_advisory": {"ghsa_id": issue.vuln}, "html_url": "https://github.com/example/app/security/1"},
            {"security_advisory": {"ghsa_id": "GHSA-other"}, "html_url": "https://github.com/example/app/security/2"},
        ]
        return json.dumps([alerts])

    monkeypatch.setattr(sre_common, "run_gh", gh)
    assert [link["url"][-6:] for link in st.find_links(issue, config)] == ["pull/3", "rity/1"]
    assert "repos/example/app/dependabot/alerts?state=open&per_page=100" in seen[1]


def test_a_component_name_cannot_add_a_search_qualifier():
    assert st._search_term('lib" org:other is:public') == '"lib  org other is public"'  # pylint: disable=protected-access


# --- the policy ---------------------------------------------------------------------


def test_only_a_security_session_may_run_submit_and_context(tmp_path):
    submit_rule = f"Bash(uv run {tmp_path / 'security_triage.py'} submit *)"
    for rules in (
        chat_policy.rules(chat(), tmp_path),
        chat_policy.question_rules(chat(), tmp_path),
        chat_policy.triage_rules(chat(), tmp_path),
    ):
        assert not any("security_triage" in rule for rule in rules["allow"])
    for urgent in (False, True):
        rules = chat_policy.security_rules(chat(), urgent, tmp_path)
        assert submit_rule in rules["allow"] and submit_rule not in rules["deny"]
        assert f"Bash(uv run {tmp_path / 'security_triage.py'} check *)" not in rules["allow"]
        assert not any("assist.py" in rule for rule in rules["allow"])
        assert "Bash(gh issue comment *)" not in rules["allow"]
        assert set(chat_policy.default_deny(tmp_path)) <= set(rules["deny"])


def test_a_quiet_session_can_open_no_record(tmp_path):
    quiet, urgent = (chat_policy.security_rules(chat(), mode, tmp_path) for mode in (False, True))
    opens = f"Bash(uv run {tmp_path / 'incident.py'} open --auto *)"
    assert opens in urgent["allow"] and opens not in quiet["allow"]
    assert f"Bash(uv run {tmp_path / 'incident.py'} open *)" in quiet["deny"]
    assert not any("share.py" in rule or "timeline.py" in rule for rule in quiet["allow"])


@pytest.mark.parametrize("urgent", [False, True])
def test_settings_json_picks_the_security_rules(tmp_path, urgent):
    settings = json.loads(chat_policy.settings_json(chat(), tmp_path, triage=urgent, security=True))
    assert settings["permissions"] == chat_policy.security_rules(chat(), urgent, tmp_path)


# --- the site ------------------------------------------------------------------------


def errors_of(edit_site, section, with_runner=True, with_chat=True):
    def change(doc):
        doc["security_triage"] = section
        if with_runner:
            doc["runner"] = {"enabled": False, "source": "alerts", "tracker_repo": "catalog"}
        if with_chat:
            doc["chat"] = chat()

    return validate_site.validate(edit_site(change)).errors


def test_the_section_needs_chat_and_a_private_tracker(edit_site):
    assert any("security_triage: needs a chat section" in e for e in errors_of(edit_site, SECTION, with_chat=False))


def test_the_section_needs_the_runner_tracker(edit_site):
    assert any("security_triage: needs runner.tracker_repo" in e for e in errors_of(edit_site, SECTION, False))


@pytest.mark.parametrize("bad", [{"owner": "a b"}, {"daily_sessions": 0}, {"trusted_authors": []}, {"extra": 1}])
def test_bad_values_are_refused(edit_site, bad):
    assert any("security_triage" in e for e in errors_of(edit_site, {**SECTION, **bad}))


def test_a_good_section_adds_no_error(edit_site):
    assert not [e for e in errors_of(edit_site, SECTION) if "security_triage" in e]


# --- fetching --------------------------------------------------------------------------


def test_fetch_reads_every_page(monkeypatch):
    pages = [
        {"nodes": [node(1), {}], "pageInfo": {"hasNextPage": True, "endCursor": "c"}},
        {"nodes": [node(2)], "pageInfo": {"hasNextPage": False, "endCursor": None}},
    ]
    calls = []

    def gh(args, _stdin=None, _timeout=None):
        calls.append(args)
        return json.dumps({"data": {"viewer": {"login": "bot-owner"}, "search": pages[len(calls) - 1]}})

    monkeypatch.setattr(sre_common, "run_gh", gh)
    assert [issue.number for issue in st.fetch(SETTINGS)] == [1, 2]
    assert "after=c" in calls[1]


def test_a_refused_search_is_an_error_not_an_empty_list(monkeypatch):
    monkeypatch.setattr(sre_common, "run_gh", lambda *_args: json.dumps({"errors": [{"message": "x"}]}))
    with pytest.raises(sre_common.SiteError):
        st.fetch(SETTINGS)


def test_a_comment_beyond_the_last_hundred_is_found(monkeypatch):
    busy = node(1)
    busy["comments"]["totalCount"] = 150

    def gh(args, _stdin=None, _timeout=None):
        if "graphql" in args:
            page = {"nodes": [busy], "pageInfo": {"hasNextPage": False}}
            return json.dumps({"data": {"viewer": {"login": "bot-owner"}, "search": page}})
        return json.dumps([[{"user": {"login": "bot-owner"}, "body": MARKER}]])

    monkeypatch.setattr(sre_common, "run_gh", gh)
    assert st.fetch(SETTINGS)[0].triaged


def test_an_apps_own_comment_counts_when_fetched(monkeypatch):
    """GraphQL gives the App viewer and its comments without '[bot]': both get it back, so they match."""
    mine = node(1)
    mine["comments"]["nodes"] = [{"author": {"login": "writer", "__typename": "Bot"}, "body": MARKER}]

    def gh(_args, _stdin=None, _timeout=None):
        page = {"nodes": [mine], "pageInfo": {"hasNextPage": False}}
        return json.dumps({"data": {"viewer": {"login": "writer", "__typename": "Bot"}, "search": page}})

    monkeypatch.setattr(sre_common, "run_gh", gh)
    assert st.fetch(SETTINGS)[0].triaged


# --- nothing about a finding leaves the private repositories ---------------------------------

PUBLIC = ["issue", "comment", "3", "--repo", "example/public", "--body-file", "-"]


@pytest.mark.parametrize(
    "args",
    [
        PUBLIC,
        ["issue", "create", "--repo", "example/public", "--title", "x"],
        ["issue", "edit", "3", "--repo", "example/public"],
        ["issue", "close", "3", "--repo", "example/public"],
        ["pr", "create", "--repo", "example/public"],
        ["issue", "create", "--title", "x"],
        ["issue", "create", "--repo"],
    ],
)
def test_a_security_conversation_cannot_write_to_a_public_repository(monkeypatch, args):
    monkeypatch.setenv(sre_common.PRIVATE_ENV, "example/tracker,example/Catalog")
    with pytest.raises(sre_common.SiteError, match="private repository"):
        sre_common.run_gh(args)


def test_it_can_write_to_a_private_one_and_read_anything(monkeypatch):
    monkeypatch.setenv(sre_common.PRIVATE_ENV, "example/tracker,example/Catalog")
    sre_common.check_private_write(["issue", "comment", "3", "--repo", "example/catalog"])
    sre_common.check_private_write(["issue", "view", "3", "--repo", "example/public"])
    monkeypatch.setenv(sre_common.PRIVATE_ENV, "")
    with pytest.raises(sre_common.SiteError):
        sre_common.check_private_write(PUBLIC)
    monkeypatch.delenv(sre_common.PRIVATE_ENV)
    sre_common.check_private_write(PUBLIC)


# --- package issues (homelabia#575) ---------------------------------------------------


def package_text(fps, key="dt-pkg:host-a:tar@7.5.22", absent=False):
    lines = [
        "## tar 7.5.22 on host-a: 2 advisories",
        "",
        "| | |",
        "|---|---|",
        "| Project | `host-a` |",
        "| Exposure | public |",
        "| Component | `tar` `7.5.22` |",
        "| Severity | HIGH |",
        "| EPSS | 0.3000 (percentile 0.9) |",
        "| Known exploited (KEV) | no |",
        "",
        f"<!-- dt-advisories: {' '.join(fps)} -->",
    ]
    if absent:
        lines.append("<!-- dt-absent-since:2026-12-01 -->")
    lines.append(f"<!-- {key} -->")
    return "\n".join(lines)


PKG_FPS = ["dt:host-a:GHSA-2222-2222-2222", "dt:host-a:GHSA-1111-1111-1111"]


def test_advisory_hash_vector_shared_with_the_other_implementations():
    # The same vector is asserted in sre-security-probe and sbom-scanner.
    assert st.advisory_hash(["dt:p:CVE-2", "dt:p:CVE-1"]) == "839a826b768e"


def test_a_package_issue_is_read_with_all_its_advisories():
    (issue,) = issues(node(9, text=package_text(PKG_FPS)))
    assert issue.advisories == sorted(PKG_FPS)
    assert issue.fingerprint == f"dt-pkg:host-a:tar@7.5.22:{st.advisory_hash(PKG_FPS)}"
    assert issue.project == "host-a"
    assert issue.vulns == ["GHSA-1111-1111-1111", "GHSA-2222-2222-2222"]
    assert (issue.component, issue.severity, issue.epss) == ("tar", "high", 0.3)


def test_a_package_issue_may_have_an_absent_line_above_its_key():
    (issue,) = issues(node(9, text=package_text(PKG_FPS, absent=True)))
    assert issue.advisories == sorted(PKG_FPS)


def test_an_advisory_line_counts_only_directly_above_the_key():
    text = package_text(PKG_FPS).replace("<!-- dt-pkg", "trailing text\n<!-- dt-pkg")
    assert not issues(node(9, text=text))


def test_a_package_triage_counts_only_for_the_current_advisory_list():
    key = f"dt-pkg:host-a:tar@7.5.22:{st.advisory_hash(PKG_FPS)}"
    old = f"dt-pkg:host-a:tar@7.5.22:{st.advisory_hash(PKG_FPS[:1])}"
    done = node(9, text=package_text(PKG_FPS), comments=[("bot-owner", f"t\n<!-- sre-triage:{key} -->")])
    stale = node(10, text=package_text(PKG_FPS), comments=[("bot-owner", f"t\n<!-- sre-triage:{old} -->")])
    assert [i.triaged for i in issues(done, stale)] == [True, False]


def test_a_batch_file_without_advisories_still_loads():
    (issue,) = issues(node(7))
    data = st.asdict(issue)
    data.pop("advisories")
    assert st.Issue(**data).advisories == []
