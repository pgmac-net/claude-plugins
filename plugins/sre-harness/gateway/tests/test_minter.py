"""The writer App's token minter (homelabia#623, ADR 0038). Offline: GitHub is faked."""

from __future__ import annotations

import json
import logging
import stat

import pytest

from sre_gateway import minter

github_app = minter.github_app

SECRET = "ghs_" + "x" * 36


def settings(tmp_path, repositories=("homelabia", "incidents", "sre-catalog")):
    key = tmp_path / "key.pem"
    key.write_text("not read: jwt is faked\n", encoding="utf-8")
    folder = tmp_path / "token"
    folder.mkdir()
    return minter.Settings(github_app.App("6322884", str(key)), 195521833, tuple(repositories), folder)


@pytest.fixture(name="github")
def fixture_github(monkeypatch):
    """A fake GitHub: records requests; 'fail' makes the next N token requests fail."""
    state = {"requests": [], "fail": 0, "covers": None}

    def request(method, url, _bearer, body=None):
        state["requests"].append((method, url, body))
        if url.endswith("/app"):
            return {"slug": "sre-harness-writer"}
        if state["fail"]:
            state["fail"] -= 1
            raise github_app.GitHubAppError(f"{method} {url}: HTTP 502")
        names = state["covers"] if state["covers"] is not None else body["repositories"]
        return {
            "token": SECRET,
            "expires_at": "2026-12-21T09:00:00Z",
            "repositories": [{"name": n} for n in names],
            "permissions": body["permissions"],
        }

    monkeypatch.setattr(github_app, "request", request)
    monkeypatch.setattr(github_app.App, "jwt", lambda self, now: "jwt")
    return state


@pytest.mark.usefixtures("github")
def test_a_mint_writes_the_token_alone_and_a_secret_free_summary(tmp_path):
    s = settings(tmp_path)
    minter.mint(s, 1000.0, "sre-harness-writer[bot]")
    token = s.folder / "token"
    assert token.read_text(encoding="utf-8") == SECRET
    assert stat.S_IMODE(token.stat().st_mode) == 0o640
    meta = json.loads((s.folder / "token.json").read_text(encoding="utf-8"))
    assert SECRET not in json.dumps(meta)
    assert meta == {
        "login": "sre-harness-writer[bot]",
        "minted_at": 1000.0,
        "expires_at": github_app.parse_time("2026-12-21T09:00:00Z"),
        "repositories": ["homelabia", "incidents", "sre-catalog"],
        "permissions": minter.PERMISSIONS,
    }
    assert not [p for p in s.folder.iterdir() if p.name.startswith(".")], "no temporary file left behind"


def test_the_token_is_narrowed_to_the_repositories_and_four_permissions(tmp_path, github):
    s = settings(tmp_path)
    minter.mint(s, 0, "bot")
    (_method, url, body) = github["requests"][-1]
    assert url == "https://api.github.com/app/installations/195521833/access_tokens"
    assert body == {
        "repositories": ["homelabia", "incidents", "sre-catalog"],
        "permissions": {"contents": "write", "issues": "write", "pull_requests": "write", "metadata": "read"},
    }


def test_a_token_missing_a_repository_is_refused_and_nothing_is_written(tmp_path, github):
    github["covers"] = ["sre-catalog"]
    s = settings(tmp_path)
    with pytest.raises(github_app.GitHubAppError, match="install the App on every repository"):
        minter.mint(s, 0, "bot")
    assert not (s.folder / "token").exists()


def test_a_failed_mint_keeps_the_previous_token(tmp_path, github):
    s = settings(tmp_path)
    minter.mint(s, 0, "bot")
    github["fail"] = 1
    with pytest.raises(github_app.GitHubAppError):
        minter.mint(s, 1, "bot")
    assert (s.folder / "token").read_text(encoding="utf-8") == SECRET
    assert json.loads((s.folder / "token.json").read_text(encoding="utf-8"))["minted_at"] == 0


def test_the_loop_backs_off_after_failures_and_refreshes_after_success(tmp_path, github, caplog):
    github["fail"] = 3
    slept = []
    with caplog.at_level(logging.INFO, logger="sre_gateway.minter"):
        minter.run(settings(tmp_path), clock=lambda: 0.0, sleep=slept.append, rounds=5)
    assert slept == [30, 60, 120, minter.REFRESH_SECONDS, minter.REFRESH_SECONDS]
    assert "minted a token as sre-harness-writer[bot]" in caplog.text
    assert SECRET not in caplog.text


@pytest.mark.usefixtures("github")
def test_healthy_means_ten_minutes_left(tmp_path):
    s = settings(tmp_path)
    assert not minter.healthy(s.folder, 0)
    minter.mint(s, 0, "bot")
    expires = github_app.parse_time("2026-12-21T09:00:00Z")
    assert minter.healthy(s.folder, expires - 601)
    assert not minter.healthy(s.folder, expires - 599)


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({}, "set SRE_GITHUB_APP_ID, SRE_GITHUB_INSTALLATION_ID, SRE_GITHUB_REPOSITORIES"),
        (
            {"SRE_GITHUB_APP_ID": "1", "SRE_GITHUB_INSTALLATION_ID": "x", "SRE_GITHUB_REPOSITORIES": "a"},
            "not a number",
        ),
        (
            {"SRE_GITHUB_APP_ID": "1", "SRE_GITHUB_INSTALLATION_ID": "2", "SRE_GITHUB_REPOSITORIES": "o/a"},
            "names, not owner/name",
        ),
    ],
)
def test_settings_say_what_is_missing(tmp_path, env, message):
    key = tmp_path / "key.pem"
    key.write_text("k", encoding="utf-8")
    with pytest.raises(minter.MinterError, match=message):
        minter.Settings.from_env({**env, "SRE_GITHUB_APP_KEY_FILE": str(key)})


def test_settings_from_env(tmp_path):
    key = tmp_path / "key.pem"
    key.write_text("k", encoding="utf-8")
    s = minter.Settings.from_env(
        {
            "SRE_GITHUB_APP_ID": "6322884",
            "SRE_GITHUB_INSTALLATION_ID": "195521833",
            "SRE_GITHUB_REPOSITORIES": "sre-catalog, incidents,homelabia",
            "SRE_GITHUB_APP_KEY_FILE": str(key),
            "SRE_GITHUB_TOKEN_DIR": str(tmp_path),
        }
    )
    assert s.repositories == ("homelabia", "incidents", "sre-catalog")
    assert s.installation == 195521833
    assert s.folder == tmp_path


def test_a_missing_key_is_named(tmp_path):
    with pytest.raises(minter.MinterError, match="no App key at"):
        minter.Settings.from_env(
            {
                "SRE_GITHUB_APP_ID": "1",
                "SRE_GITHUB_INSTALLATION_ID": "2",
                "SRE_GITHUB_REPOSITORIES": "a",
                "SRE_GITHUB_APP_KEY_FILE": str(tmp_path / "none"),
            }
        )
