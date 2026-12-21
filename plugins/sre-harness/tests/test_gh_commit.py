"""gh_commit.py: files committed through GitHub's API, signed by GitHub (homelabia#623, ADR 0038). Offline."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess

import gh_commit
import pytest
import sre_common

REPO = "pgmac-net/incidents"


@pytest.fixture(name="checkout")
def fixture_checkout(tmp_path, monkeypatch):
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    subprocess.run(["git", "init", "-q", "-b", "main", str(tmp_path)], check=True)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "pir.md").write_text("# PIR\n", encoding="utf-8")
    (tmp_path / "src" / "index.md").write_text("- pir\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    for name in (sre_common.READONLY_ENV, sre_common.PRIVATE_ENV, sre_common.TRIAGE_ENV):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


@pytest.fixture(name="github")
def fixture_github(monkeypatch):
    """gh, faked: the default branch is main at 'base0', 'pir/old' exists at 'old0'; records every call."""
    state = {"calls": [], "refuse": ""}

    def run_gh(args, stdin=None, **_ignored):
        state["calls"].append((args, stdin))
        if args == ["api", f"repos/{REPO}"]:
            return json.dumps({"default_branch": "main"})
        if args[:2] == ["api", f"repos/{REPO}/git/ref/heads/main"]:
            return json.dumps({"object": {"sha": "base0"}})
        if args[:2] == ["api", f"repos/{REPO}/git/ref/heads/pir/old"]:
            return json.dumps({"object": {"sha": "old0"}})
        if args[1].startswith(f"repos/{REPO}/git/ref/heads/"):
            raise sre_common.SiteError("gh api repos/… failed: gh: Not Found (HTTP 404)")
        if args[:2] == ["api", "graphql"]:
            if state["refuse"]:
                return json.dumps({"errors": [{"message": state["refuse"]}]})
            return json.dumps({"data": {"createCommitOnBranch": {"commit": {"oid": "c0ffee", "url": "u"}}}})
        return "{}"

    monkeypatch.setattr(gh_commit.sre_common, "run_gh", run_gh)
    return state


def committed_input(github) -> dict:
    (args, body) = github["calls"][-1]
    assert args == ["api", "graphql", "--input", "-"]
    return json.loads(body)["variables"]["input"]


@pytest.mark.usefixtures("checkout")
def test_a_new_branch_starts_at_the_default_branch_and_gets_one_signed_commit(github, capsys):
    code = gh_commit.main(["--repo", REPO, "--branch", "pir/new", "--message", "PIR: x\n\nbody", "src/pir.md"])
    assert code == 0
    created = [args for args, _ in github["calls"] if "--method" in args]
    assert created == [
        ["api", "--method", "POST", f"repos/{REPO}/git/refs", "-f", "ref=refs/heads/pir/new", "-f", "sha=base0"]
    ]
    made = committed_input(github)
    assert made["expectedHeadOid"] == "base0"
    assert made["branch"] == {"repositoryNameWithOwner": REPO, "branchName": "pir/new"}
    assert made["message"] == {"headline": "PIR: x", "body": "body"}
    assert [(a["path"], base64.b64decode(a["contents"])) for a in made["fileChanges"]["additions"]] == [
        ("src/pir.md", b"# PIR\n")
    ]
    assert json.loads(capsys.readouterr().out)["commit"] == "c0ffee"


@pytest.mark.usefixtures("checkout")
def test_an_existing_branch_gets_the_commit_on_top(github):
    assert gh_commit.main(["--repo", REPO, "--branch", "pir/old", "--message", "m", "src/index.md"]) == 0
    assert not [args for args, _ in github["calls"] if "--method" in args], "no branch is created"
    assert committed_input(github)["expectedHeadOid"] == "old0"


@pytest.mark.usefixtures("checkout")
def test_deletions_are_paths_in_the_checkout(github):
    assert gh_commit.main(["--repo", REPO, "--branch", "pir/old", "--message", "m", "--delete", "src/gone.md"]) == 0
    assert committed_input(github)["fileChanges"]["deletions"] == [{"path": "src/gone.md"}]


@pytest.mark.usefixtures("checkout", "github")
@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--branch", "main", "--message", "m", "src/pir.md"], "is the default branch"),
        (["--branch", "pir/x", "--message", "m", "../outside.md"], "outside the checkout"),
        (["--branch", "pir/x", "--message", "m", "src/missing.md"], "not a regular file"),
        (["--branch", "pir/x", "--message", "m", ".git/config"], "inside .git"),
        (["--branch", "pir/x", "--message", "", "src/pir.md"], "needs a first line"),
        (["--branch", "pir/x", "--message", "m"], "at least one file"),
        (["--branch", "../x", "--message", "m", "src/pir.md"], "not a branch name"),
    ],
)
def test_refusals(argv, message, capsys):
    assert gh_commit.main(["--repo", REPO, *argv]) == 2
    assert message in capsys.readouterr().err


@pytest.mark.usefixtures("github")
def test_a_link_is_refused(checkout, capsys):
    (checkout / "src" / "link.md").symlink_to(checkout / "src" / "pir.md")
    assert gh_commit.main(["--repo", REPO, "--branch", "pir/x", "--message", "m", "src/link.md"]) == 2
    assert "not a regular file" in capsys.readouterr().err


@pytest.mark.usefixtures("checkout", "github")
@pytest.mark.parametrize(
    ("variable", "value", "message"),
    [
        (sre_common.READONLY_ENV, "1", "read-only"),
        (sre_common.TRIAGE_ENV, "0" * 32, "unattended triage"),
        (sre_common.PRIVATE_ENV, "pgmac-net/security", "only to a private repository"),
    ],
)
def test_sessions_that_may_not_write_here_are_refused(monkeypatch, variable, value, message, capsys):
    monkeypatch.setenv(variable, value)
    assert gh_commit.main(["--repo", REPO, "--branch", "pir/x", "--message", "m", "src/pir.md"]) == 2
    assert message in capsys.readouterr().err


@pytest.mark.usefixtures("checkout")
def test_a_refused_commit_says_why(github, capsys):
    github["refuse"] = "Expected branch to point to old0"
    assert gh_commit.main(["--repo", REPO, "--branch", "pir/old", "--message", "m", "src/pir.md"]) == 2
    assert "GitHub refused the commit: Expected branch to point to old0" in capsys.readouterr().err
