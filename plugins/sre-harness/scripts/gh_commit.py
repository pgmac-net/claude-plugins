#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml>=6", "jsonschema>=4.21"]
# ///
"""Commit files to a branch through GitHub's API, so GitHub signs the commit (homelabia#623, ADR 0038).

The agent's way to publish work, a post-incident review for one: under the gateway every branch
of the site's repositories requires signed commits, and a local `git commit` pushed with the
writer App's token is unsigned and refused. This commits the named files, as they are in the
working tree, onto a branch other than the default one, in one commit GitHub signs as the App.

  uv run gh_commit.py --repo pgmac-net/incidents --branch pir/catalog-5 --message "PIR: catalog-5" \\
      [--base main] [--delete old/path.md] src/incidents/2026/catalog-5.md src/incidents/index.md

Run from inside a checkout of --repo; PATHs are relative to the current directory and must lie in
the checkout. The branch is created from --base (the default branch when omitted) unless it
exists, when the commit goes on top of it. Refused: the default branch, a path outside the
checkout or a link, a read-only session, an unattended triage, and in a security conversation any
repository not listed as private. gh supplies the token; this never sees it.

Prints one JSON line: repo, branch, commit, url, files.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess  # noqa: S404 - git with an argument list, no shell
import sys
from pathlib import Path

import github_app
import sre_common
from sre_common import SiteError, guarded

REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
BRANCH = re.compile(r"^(?!/)(?!.*\.\.)(?!.*//)[A-Za-z0-9_./-]{1,200}(?<![./])$")


def _toplevel(cwd: Path) -> Path:
    git = shutil.which("git")
    if not git:
        raise SiteError("git is not installed")
    done = subprocess.run(  # noqa: S603 - fixed argument list
        [git, "-C", str(cwd), "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=False
    )
    if done.returncode != 0:
        raise SiteError("run gh_commit.py from inside a checkout of --repo")
    return Path(done.stdout.strip()).resolve()


def repo_path(top: Path, given: str, *, must_exist: bool = True) -> str:
    """The path relative to the checkout, refusing anything outside it or a link."""
    # Normalised before the containment check: relative_to compares text, so '../x' would pass it.
    path = Path(os.path.normpath(Path.cwd().resolve() / given))
    try:
        relative = path.relative_to(top)
    except ValueError:
        raise SiteError(f"{given} is outside the checkout ({top})") from None
    if ".git" in relative.parts:
        raise SiteError(f"{given} is inside .git")
    if must_exist:
        if path.is_symlink() or not path.is_file():
            raise SiteError(f"{given} is not a regular file")
        if path.resolve() != path:
            raise SiteError(f"{given} goes through a link")
    return relative.as_posix()


def check_allowed(repo: str) -> None:
    if sre_common.read_only():
        raise SiteError("this conversation is read-only: it may not commit")
    if sre_common.triage_token():
        raise SiteError("an unattended triage does not commit; a responder joins first")
    allowed = os.environ.get(sre_common.PRIVATE_ENV)
    if allowed is not None and repo.lower() not in {n.lower() for n in allowed.split(",") if n}:
        raise SiteError(
            f"this conversation is about vulnerabilities; it may write only to a private repository, not {repo}"
        )


def _api(args: list[str]) -> dict:
    return json.loads(sre_common.run_gh(["api", *args]) or "{}")


def branch_head(repo: str, branch: str) -> str | None:
    try:
        return str(_api([f"repos/{repo}/git/ref/heads/{branch}"])["object"]["sha"])
    except SiteError as exc:
        if "404" in str(exc) or "Not Found" in str(exc):
            return None
        raise


def commit(args: argparse.Namespace) -> int:
    repo, branch = args.repo, args.branch
    if not REPO.match(repo):
        raise SiteError(f"--repo {repo!r} is not owner/name")
    if not BRANCH.match(branch):
        raise SiteError(f"--branch {branch!r} is not a branch name this tool will write")
    check_allowed(repo)
    headline = args.message.partition("\n")[0].strip()
    if not headline:
        raise SiteError("--message needs a first line")
    top = _toplevel(Path.cwd())
    names = [repo_path(top, given) for given in args.paths]
    additions = {name: (top / name).read_bytes() for name in names}
    deletions = tuple(repo_path(top, given, must_exist=False) for given in args.delete)
    if not additions and not deletions:
        raise SiteError("name at least one file to commit or --delete")
    default = str(_api([f"repos/{repo}"])["default_branch"])
    if branch == default:
        raise SiteError(f"{branch} is the default branch of {repo}: commit to a branch and open a pull request")
    head = branch_head(repo, branch)
    if head is None:
        base = args.base or default
        start = branch_head(repo, base)
        if start is None:
            raise SiteError(f"--base {base} does not exist in {repo}")
        sre_common.run_gh(
            [
                "api",
                "--method",
                "POST",
                f"repos/{repo}/git/refs",
                "-f",
                f"ref=refs/heads/{branch}",
                "-f",
                f"sha={start}",
            ]
        )
        head = start
    change = github_app.Change(args.message, additions, deletions)
    body = json.dumps(
        {"query": github_app.COMMIT_ON_BRANCH, "variables": {"input": change.commit_input(repo, branch, head)}}
    )
    answer = json.loads(sre_common.run_gh(["api", "graphql", "--input", "-"], stdin=body) or "{}")
    made = ((answer.get("data") or {}).get("createCommitOnBranch") or {}).get("commit")
    if answer.get("errors") or not made:
        messages = "; ".join(str(e.get("message", "")) for e in answer.get("errors") or []) or "no commit returned"
        raise SiteError(f"GitHub refused the commit: {messages}")
    print(
        json.dumps(
            {
                "repo": repo,
                "branch": branch,
                "commit": made["oid"],
                "url": made.get("url", ""),
                "files": sorted(additions) + [f"deleted {p}" for p in sorted(deletions)],
            }
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--branch", required=True)
    parser.add_argument("--base", help="the branch a new branch starts from (default: the default branch)")
    parser.add_argument("--message", required=True)
    parser.add_argument("--delete", action="append", default=[], metavar="PATH")
    parser.add_argument("paths", nargs="*", metavar="PATH")
    args = parser.parse_args(argv)
    return guarded(lambda: commit(args))


if __name__ == "__main__":
    sys.exit(main())
