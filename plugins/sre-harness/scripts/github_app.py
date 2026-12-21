"""GitHub App installation tokens, and commits that GitHub signs (homelabia#623, ADR 0038).

The writer App's private key signs a short JWT; the JWT buys an installation token that lasts an
hour. The token can be narrowed when it is minted: to named repositories and to fewer permissions
than the App has. The JWT is signed RS256 by openssl, as the security probe does: the standard
library has no RSA, and the image already carries openssl.

Commits go through the GraphQL API (`createCommitOnBranch`). GitHub signs those as the App, so they
show Verified, which a local `git commit` pushed with the same token never is: an App cannot hold a
signing key. A branch is created with the REST API first, at a known commit.

No token, key or JWT is ever printed or put in an error message.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess  # noqa: S404 - openssl, argument list, no shell
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

API = "https://api.github.com"
TIMEOUT = 30
JWT_SECONDS = 540
USER_AGENT = "sre-harness"

COMMIT_ON_BRANCH = """
mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid url } }
}
"""


class GitHubAppError(RuntimeError):
    """A GitHub request failed. The message never carries a credential."""


def b64url(data: bytes) -> str:
    """Unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def parse_time(text: str) -> float:
    """Epoch seconds of an ISO 8601 time ('Z' or an offset)."""
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def request(method: str, url: str, bearer: str, body: dict[str, Any] | None = None) -> Any:
    """One JSON request; returns the decoded body. Errors name the status and GitHub's message only."""
    data = None if body is None else json.dumps(body).encode()
    headers = {
        "Authorization": f"Bearer {bearer}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    where = f"{method} {url.split('?', maxsplit=1)[0]}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310 - https API URL
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=TIMEOUT) as response:
            raw = response.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        try:
            message = json.loads(exc.read() or b"{}").get("message", "")
        except ValueError:
            message = ""
        raise GitHubAppError(f"{where}: HTTP {exc.code} {message}".strip()) from None
    except (urllib.error.URLError, TimeoutError) as exc:
        raise GitHubAppError(f"{where}: {type(exc).__name__}") from None


@dataclass
class Token:
    """A minted installation token; the value never appears in a repr."""

    value: str = field(repr=False)
    expires_at: float
    repositories: list[str] = field(default_factory=list)
    permissions: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class App:
    """A GitHub App: its ID and the path of its private key (never the key itself)."""

    app_id: str
    key_file: str
    api: str = API

    def jwt(self, now: float) -> str:
        """A 9-minute App JWT. The security probe keeps its own copy: its image carries only probes/."""
        header = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
        claims = b64url(
            json.dumps({"iat": int(now) - 60, "exp": int(now) + JWT_SECONDS, "iss": str(self.app_id)}).encode()
        )
        signing_input = f"{header}.{claims}".encode()
        openssl = shutil.which("openssl")
        if openssl is None:
            raise GitHubAppError("openssl is not on PATH")
        try:
            signed = subprocess.run(  # noqa: S603 - fixed argument list
                [openssl, "dgst", "-sha256", "-sign", str(Path(self.key_file).expanduser())],
                input=signing_input,
                capture_output=True,
                check=True,
                timeout=TIMEOUT,
            ).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            raise GitHubAppError(f"cannot sign the App JWT with {self.key_file}") from exc
        return f"{header}.{claims}.{b64url(signed)}"

    def installation_id(self, owner: str, repo: str, now: float) -> int:
        """The App's installation that covers owner/repo."""
        return int(request("GET", f"{self.api}/repos/{owner}/{repo}/installation", self.jwt(now))["id"])

    def token(
        self,
        installation: int,
        now: float,
        repositories: list[str] | None = None,
        permissions: dict[str, str] | None = None,
    ) -> Token:
        """Mint an installation token, narrowed to these repositories (names, not owner/name) and permissions."""
        body: dict[str, Any] = {}
        if repositories:
            body["repositories"] = repositories
        if permissions:
            body["permissions"] = permissions
        answer = request("POST", f"{self.api}/app/installations/{installation}/access_tokens", self.jwt(now), body)
        return Token(
            value=str(answer["token"]),
            expires_at=parse_time(str(answer["expires_at"])),
            repositories=[r["name"] for r in answer.get("repositories") or []],
            permissions=dict(answer.get("permissions") or {}),
        )


# --- commits GitHub signs ------------------------------------------------------------------------


@dataclass(frozen=True)
class Change:
    """One commit's contents: a message, files to write (path -> bytes) and paths to delete."""

    message: str
    additions: dict[str, bytes] = field(default_factory=dict)
    deletions: tuple[str, ...] = ()

    def commit_input(self, name_with_owner: str, branch: str, head: str) -> dict[str, Any]:
        """The createCommitOnBranch input: every addition base64, made only if the branch is at head."""
        headline, _, rest = self.message.partition("\n")
        changes: dict[str, Any] = {
            "additions": [
                {"path": path, "contents": base64.b64encode(data).decode("ascii")}
                for path, data in sorted(self.additions.items())
            ]
        }
        if self.deletions:
            changes["deletions"] = [{"path": path} for path in sorted(self.deletions)]
        message: dict[str, str] = {"headline": headline}
        if rest.strip():
            message["body"] = rest.strip()
        return {
            "branch": {"repositoryNameWithOwner": name_with_owner, "branchName": branch},
            "message": message,
            "expectedHeadOid": head,
            "fileChanges": changes,
        }


@dataclass(frozen=True)
class Repo:
    """One repository, reached with one token."""

    owner: str
    name: str
    token: str = field(repr=False)
    api: str = API

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        """A REST request under /repos/<owner>/<name>."""
        return request(method, f"{self.api}/repos/{self.owner}/{self.name}{path}", self.token, body)

    def default_branch(self) -> str:
        return str(self.call("GET", "")["default_branch"])

    def branch_head(self, branch: str) -> str:
        return str(self.call("GET", f"/git/ref/heads/{branch}")["object"]["sha"])

    def create_branch(self, branch: str, sha: str) -> None:
        self.call("POST", "/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha})

    def delete_branch(self, branch: str) -> None:
        self.call("DELETE", f"/git/refs/heads/{branch}")

    def commit(self, branch: str, head: str, change: Change) -> dict[str, str]:
        """Make the commit; returns {'oid', 'url'}. GitHub refuses it if the branch is no longer at head."""
        variables = {"input": change.commit_input(f"{self.owner}/{self.name}", branch, head)}
        body = request("POST", f"{self.api}/graphql", self.token, {"query": COMMIT_ON_BRANCH, "variables": variables})
        if body.get("errors"):
            messages = "; ".join(str(e.get("message", "")) for e in body["errors"])
            raise GitHubAppError(f"createCommitOnBranch: {messages}")
        return body["data"]["createCommitOnBranch"]["commit"]

    def verification(self, sha: str) -> dict[str, Any]:
        """Whether GitHub shows the commit Verified, why, and who it names as author and committer."""
        body = self.call("GET", f"/commits/{sha}")
        commit = body["commit"]
        return {
            "verified": bool(commit["verification"]["verified"]),
            "reason": commit["verification"]["reason"],
            "author": (body.get("author") or {}).get("login") or commit["author"]["name"],
            "committer": (body.get("committer") or {}).get("login") or commit["committer"]["name"],
        }
