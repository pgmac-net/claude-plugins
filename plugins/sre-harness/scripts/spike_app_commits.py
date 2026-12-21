#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Spike for homelabia#623: do the writer App's commits come out Verified, and what is refused?

Run by a person with the App's key file; nothing here prints a token, a JWT or the key. Every
change happens on a throwaway branch `spike/623-<time>` in the named repository, deleted at the end
(unless --keep). The merge test runs only with --try-merge, and only once the default branch is
shown as protected, so it cannot merge into it by accident.

  uv run scripts/spike_app_commits.py --app-id 123456 --key-file ~/Downloads/writer.pem \\
      --repo pgmac-net/sre-catalog [--image-bytes 1000000] [--try-merge] [--keep]

Checks, one line each, then a JSON summary:
  mint         a token narrowed to the one repository and the write permissions
  api-commit   createCommitOnBranch with text, a binary of --image-bytes and a page: Verified?
  amend        a second commit on top (expectedHeadOid = the first): Verified?
  stale-head   a commit naming an old head: refused, as it must be
  git-data     the REST Git Data API (blob, tree, commit, ref): Verified? (the fallback)
  git-push     an ordinary local commit pushed with the token: accepted? Verified?
  merge        (--try-merge) a pull request into the default branch: refused?
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess  # noqa: S404 - git, argument lists, no shell
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import github_app  # noqa: E402  pylint: disable=wrong-import-position

WRITE = {"contents": "write", "pull_requests": "write", "metadata": "read"}


class Report:
    """The checks so far: one printed line each, and the JSON summary at the end."""

    def __init__(self) -> None:
        self.results: dict[str, dict[str, Any]] = {}

    def say(self, check: str, ok: bool | None, detail: str) -> None:
        mark = {True: "PASS", False: "FAIL", None: "INFO"}[ok]
        print(f"{mark:4}  {check:11} {detail}", flush=True)
        self.results[check] = {"ok": ok, "detail": detail}

    def failed(self) -> bool:
        return any(r["ok"] is False for r in self.results.values())


def git_env(token: str) -> dict[str, str]:
    """git with the token as a header from the environment: never on a command line or in a URL."""
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    settings = {
        "http.https://github.com/.extraheader": f"Authorization: Basic {basic}",
        "user.name": "spike-623",
        "user.email": "spike-623@users.noreply.github.com",
    }
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"})
    env["GIT_CONFIG_COUNT"] = str(len(settings))
    for i, (key, value) in enumerate(settings.items()):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    return env


def git_data_commit(repo: github_app.Repo, branch: str, head: str) -> str:
    """The fallback path: blob, tree, commit and ref through REST. Returns the new commit's sha."""
    blob = repo.call("POST", "/git/blobs", {"content": "git data api\n", "encoding": "utf-8"})
    parent = repo.call("GET", f"/git/commits/{head}")
    entry = {"path": "spike/623/git-data.txt", "mode": "100644", "type": "blob", "sha": blob["sha"]}
    tree = repo.call("POST", "/git/trees", {"base_tree": parent["tree"]["sha"], "tree": [entry]})
    commit = repo.call(
        "POST", "/git/commits", {"message": "spike: git data api", "tree": tree["sha"], "parents": [head]}
    )
    repo.call("PATCH", f"/git/refs/heads/{branch}", {"sha": commit["sha"]})
    return str(commit["sha"])


def push_test(repo: github_app.Repo, branch: str, report: Report) -> None:
    """Commit locally and push with the token: what GitHub does with an unsigned commit."""
    git = shutil.which("git")
    if git is None:
        report.say("git-push", None, "skipped: git is not on PATH")
        return
    env = git_env(repo.token)
    url = f"https://github.com/{repo.owner}/{repo.name}.git"

    def run(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - git with an argument list
            [git, *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=120, check=False
        )

    with tempfile.TemporaryDirectory(prefix="spike-623-") as scratch:
        work = Path(scratch)
        for step in (("init", "-q"), ("fetch", "-q", "--depth", "1", url, branch), ("checkout", "-q", "FETCH_HEAD")):
            done = run(*step, cwd=work)
            if done.returncode:
                report.say("git-push", None, f"could not prepare ({step[0]}): {done.stderr.strip()[:160]}")
                return
        (work / "spike" / "623").mkdir(parents=True, exist_ok=True)
        (work / "spike" / "623" / "git-push.txt").write_text("ordinary git push\n", encoding="utf-8")
        run("add", "spike/623/git-push.txt", cwd=work)
        run("commit", "-q", "-m", "spike: ordinary git push", cwd=work)
        sha = run("rev-parse", "HEAD", cwd=work).stdout.strip()
        pushed = run("push", "-q", url, f"HEAD:refs/heads/{branch}", cwd=work)
    if pushed.returncode:
        report.say("git-push", None, f"rejected by GitHub: {' '.join(pushed.stderr.split())[:200]}")
        return
    seen = repo.verification(sha)
    report.say("git-push", None, f"accepted; verified={seen['verified']} ({seen['reason']})")


def merge_test(repo: github_app.Repo, branch: str, report: Report) -> None:
    """Open a pull request into the default branch and try to merge it: it must be refused."""
    default = repo.default_branch()
    if not repo.call("GET", f"/branches/{default}").get("protected"):
        report.say("merge", None, f"skipped: {default} is not protected yet, so a merge test could really merge")
        return
    pull = repo.call("POST", "/pulls", {"title": "spike 623: merge must be refused", "head": branch, "base": default})
    try:
        repo.call("PUT", f"/pulls/{pull['number']}/merge", {"merge_method": "squash"})
        report.say("merge", False, f"MERGED pull request #{pull['number']} into {default}: the App can merge")
    except github_app.GitHubAppError as exc:
        report.say("merge", True, f"refused: {exc}")
    finally:
        try:
            repo.call("PATCH", f"/pulls/{pull['number']}", {"state": "closed"})
        except github_app.GitHubAppError:
            pass


def commit_checks(repo: github_app.Repo, branch: str, base: str, image_bytes: int, report: Report) -> str:
    """The API commit, the amend, the stale head and the Git Data fallback. Returns the branch head."""
    first_change = github_app.Change(
        "spike: API commit\n\nthree files",
        {
            "spike/623/README.md": b"# Spike 623\n\nThrowaway: API commits from the writer App.\n",
            "spike/623/data.bin": os.urandom(image_bytes),
            "spike/623/page.md": b"![data](data.bin)\n",
        },
    )
    size = len(json.dumps(first_change.commit_input(f"{repo.owner}/{repo.name}", branch, base)))
    started = time.time()
    first = repo.commit(branch, base, first_change)
    seen = repo.verification(first["oid"])
    report.say(
        "api-commit",
        seen["verified"],
        f"verified={seen['verified']} ({seen['reason']}), author {seen['author']}, "
        f"request {size / 1e6:.2f} MB, {time.time() - started:.1f}s",
    )

    second = repo.commit(
        branch, first["oid"], github_app.Change("spike: amend", {"spike/623/README.md": b"# Spike 623\n\namended\n"})
    )
    seen = repo.verification(second["oid"])
    report.say("amend", seen["verified"], f"verified={seen['verified']} ({seen['reason']})")

    try:
        repo.commit(branch, base, github_app.Change("spike: stale", {"spike/623/x.txt": b"x\n"}))
        report.say("stale-head", False, "accepted a commit on a stale head")
    except github_app.GitHubAppError as exc:
        report.say("stale-head", True, f"refused: {str(exc)[:160]}")

    sha = git_data_commit(repo, branch, second["oid"])
    seen = repo.verification(sha)
    report.say("git-data", None, f"verified={seen['verified']} ({seen['reason']})")
    return sha


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--app-id", required=True)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--image-bytes", type=int, default=1_000_000)
    parser.add_argument("--try-merge", action="store_true")
    parser.add_argument("--keep", action="store_true", help="leave the spike branch for a look")
    args = parser.parse_args(argv)
    owner, name = args.repo.split("/", 1)
    report = Report()
    branch = f"spike/623-{time.strftime('%Y%m%d-%H%M%S')}"

    app = github_app.App(args.app_id, args.key_file)
    installation = app.installation_id(owner, name, time.time())
    token = app.token(installation, time.time(), repositories=[name], permissions=WRITE)
    report.say(
        "mint",
        token.repositories == [name],
        f"installation {installation}; repositories {token.repositories}; permissions {token.permissions}; "
        f"expires in {int((token.expires_at - time.time()) / 60)} min",
    )
    repo = github_app.Repo(owner, name, token.value)
    base = repo.branch_head(repo.default_branch())
    repo.create_branch(branch, base)
    print(f"      branch {branch} at {base[:12]}", flush=True)
    try:
        commit_checks(repo, branch, base, args.image_bytes, report)
        push_test(repo, branch, report)
        if args.try_merge:
            merge_test(repo, branch, report)
    finally:
        if args.keep:
            print(f"      kept {branch}", flush=True)
        else:
            repo.delete_branch(branch)
            print(f"      deleted {branch}", flush=True)
    print(json.dumps({"repo": args.repo, "branch": branch, "results": report.results}, indent=2))
    return 1 if report.failed() else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except github_app.GitHubAppError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        sys.exit(2)
