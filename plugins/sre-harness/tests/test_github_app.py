"""github_app: App JWTs, installation tokens and API commit inputs (homelabia#623). Offline."""

from __future__ import annotations

import base64
import io
import json
import shutil
import subprocess
import types
import urllib.error
from pathlib import Path

import github_app
import pytest


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@pytest.fixture(name="key_pair")
def fixture_key_pair(tmp_path: Path) -> tuple[Path, Path]:
    if shutil.which("openssl") is None:
        pytest.skip("openssl not installed")
    key = tmp_path / "app.pem"
    public = tmp_path / "app.pub"
    subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"], check=True, capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", str(key), "-pubout", "-out", str(public)], check=True, capture_output=True)
    return key, public


def test_the_jwt_is_rs256_signed_by_the_key_and_short_lived(key_pair: tuple[Path, Path], tmp_path: Path) -> None:
    key, public = key_pair
    jwt = github_app.App("42", str(key)).jwt(now=1_000_000)
    header, claims, signature = jwt.split(".")
    assert json.loads(_unb64(header)) == {"alg": "RS256", "typ": "JWT"}
    assert json.loads(_unb64(claims)) == {"iat": 999_940, "exp": 1_000_540, "iss": "42"}
    (tmp_path / "sig").write_bytes(_unb64(signature))
    verified = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", str(public), "-signature", str(tmp_path / "sig")],
        input=f"{header}.{claims}".encode(),
        capture_output=True,
        check=False,
    )
    assert verified.returncode == 0, verified.stdout


def test_an_unreadable_key_names_the_file_and_nothing_else(tmp_path: Path) -> None:
    if shutil.which("openssl") is None:
        pytest.skip("openssl not installed")
    with pytest.raises(github_app.GitHubAppError, match="cannot sign the App JWT with .*missing.pem"):
        github_app.App("42", str(tmp_path / "missing.pem")).jwt(now=0)


def test_the_token_is_narrowed_when_minted(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = []

    def fake(method, url, bearer, body=None):
        sent.append((method, url, bearer, body))
        return {
            "token": "ghs_secretvalue",
            "expires_at": "2026-12-21T06:00:00Z",
            "repositories": [{"name": "sre-catalog"}],
            "permissions": {"contents": "write"},
        }

    monkeypatch.setattr(github_app, "request", fake)
    monkeypatch.setattr(github_app.App, "jwt", lambda self, now: "jwt")
    token = github_app.App("42", "k").token(7, 0, repositories=["sre-catalog"], permissions={"contents": "write"})
    assert sent == [
        (
            "POST",
            "https://api.github.com/app/installations/7/access_tokens",
            "jwt",
            {"repositories": ["sre-catalog"], "permissions": {"contents": "write"}},
        )
    ]
    assert token.repositories == ["sre-catalog"]
    assert token.expires_at == github_app.parse_time("2026-12-21T06:00:00Z")
    assert "ghs_secretvalue" not in repr(token)


def test_the_commit_input_is_base64_and_names_the_head() -> None:
    change = github_app.Change("audit: x (3 records)\n\nhead: abc", {"b.md": b"b", "a.bin": b"\x00\xff"}, ("old.md",))
    made = change.commit_input("pgmac-net/sre-catalog", "audit/x", "deadbeef")
    assert made == {
        "branch": {"repositoryNameWithOwner": "pgmac-net/sre-catalog", "branchName": "audit/x"},
        "message": {"headline": "audit: x (3 records)", "body": "head: abc"},
        "expectedHeadOid": "deadbeef",
        "fileChanges": {
            "additions": [{"path": "a.bin", "contents": "AP8="}, {"path": "b.md", "contents": "Yg=="}],
            "deletions": [{"path": "old.md"}],
        },
    }


def test_a_one_line_message_has_no_body_and_no_deletions_key() -> None:
    made = github_app.Change("one line", {"a": b"a"}).commit_input("o/r", "b", "h")
    assert made["message"] == {"headline": "one line"}
    assert "deletions" not in made["fileChanges"]


def test_graphql_errors_are_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(github_app, "request", lambda *a, **k: {"errors": [{"message": "Expected branch head"}]})
    repo = github_app.Repo("o", "r", "ghs_secretvalue")
    with pytest.raises(github_app.GitHubAppError, match="createCommitOnBranch: Expected branch head"):
        repo.commit("b", "h", github_app.Change("m"))
    assert "ghs_secretvalue" not in repr(repo)


def test_an_http_error_carries_the_status_and_message_but_never_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(req, timeout):
        raise urllib.error.HTTPError(
            req.full_url, 403, "Forbidden", {}, io.BytesIO(b'{"message": "Resource not accessible"}')
        )

    monkeypatch.setattr(github_app.urllib.request, "build_opener", lambda *a: types.SimpleNamespace(open=refuse))
    with pytest.raises(github_app.GitHubAppError) as caught:
        github_app.request("GET", "https://api.github.com/repos/o/r?x=1", "ghs_secretvalue")
    assert str(caught.value) == "GET https://api.github.com/repos/o/r: HTTP 403 Resource not accessible"
    assert "ghs_secretvalue" not in str(caught.value)
