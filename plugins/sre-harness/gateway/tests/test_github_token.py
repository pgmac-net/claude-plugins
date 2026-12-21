"""The '/sre status' GitHub line, from the minter's token.json (homelabia#623, ADR 0038)."""

from __future__ import annotations

import json

from sre_gateway import github_token

NOW = 1_000_000.0


def env_with(tmp_path, meta=None, raw=None):
    if raw is not None:
        (tmp_path / "token.json").write_text(raw, encoding="utf-8")
    elif meta is not None:
        (tmp_path / "token.json").write_text(json.dumps(meta), encoding="utf-8")
    return {"SRE_GITHUB_TOKEN_FILE": str(tmp_path / "token")}


def test_no_token_file_setting_is_not_configured():
    assert github_token.state({}, NOW) == "not configured"


def test_a_missing_or_broken_summary_is_no_token(tmp_path):
    assert github_token.state(env_with(tmp_path), NOW) == "no token (is the token minter running?)"
    assert github_token.state(env_with(tmp_path, raw="{nope"), NOW).startswith("no token")
    assert github_token.state(env_with(tmp_path, meta={"login": "x"}), NOW).startswith("no token")


def test_a_valid_token_says_who_and_how_long(tmp_path):
    meta = {"login": "sre-harness-writer[bot]", "minted_at": NOW - 90, "expires_at": NOW + 3510}
    said = github_token.state(env_with(tmp_path, meta), NOW)
    assert said == "token as sre-harness-writer[bot], minted 1m ago, 58m left"


def test_an_expired_token_says_so(tmp_path):
    meta = {"login": "bot", "minted_at": NOW - 7200, "expires_at": NOW - 3700}
    assert github_token.state(env_with(tmp_path, meta), NOW) == (
        "token expired 1h 1m ago (the minter has not refreshed it)"
    )


def test_the_login_is_cut_to_login_characters(tmp_path):
    meta = {"login": "<@U123> evil`ping`\n", "minted_at": NOW, "expires_at": NOW + 60}
    said = github_token.state(env_with(tmp_path, meta), NOW)
    assert said == "token as U123evilping, minted 0m ago, 1m left"


def test_the_token_itself_is_never_read(tmp_path):
    (tmp_path / "token").write_text("ghs_" + "z" * 36, encoding="utf-8")
    meta = {"login": "bot", "minted_at": NOW, "expires_at": NOW + 600}
    assert "ghs_" not in github_token.state(env_with(tmp_path, meta), NOW)
