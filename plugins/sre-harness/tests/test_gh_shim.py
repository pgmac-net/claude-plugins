"""The gateway image's gh shim (homelabia#623, ADR 0038): it reads the minted token on every call."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

SHIM = Path(__file__).resolve().parents[1] / "gateway" / "container" / "gh-shim.sh"


def run(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["sh", str(SHIM), "api", "/user"], env=env, capture_output=True, text=True, check=False)


def test_with_no_token_file_and_no_gh_token_it_says_why_and_stops(tmp_path):
    done = run({"PATH": "/usr/bin:/bin", "SRE_GITHUB_TOKEN_FILE": str(tmp_path / "token")})
    assert done.returncode == 4
    assert "no GitHub token" in done.stderr
    assert "token minter" in done.stderr


def test_an_empty_token_file_counts_as_none(tmp_path):
    (tmp_path / "token").write_text("", encoding="utf-8")
    done = run({"PATH": "/usr/bin:/bin", "SRE_GITHUB_TOKEN_FILE": str(tmp_path / "token")})
    assert done.returncode == 4


def test_the_token_is_never_printed(tmp_path):
    """The shim hands the token to gh through its environment only; nothing it prints carries it."""
    token = tmp_path / "token"
    token.write_text("ghs_" + "y" * 36, encoding="utf-8")
    done = run({"PATH": "/usr/bin:/bin", "SRE_GITHUB_TOKEN_FILE": str(token)})
    # /usr/local/libexec/gh is absent off the image, so exec fails; the token must not be in its message.
    assert "ghs_" not in done.stdout + done.stderr


@pytest.fixture(name="gh")
def fixture_gh(tmp_path):
    """The shim with a stand-in for the real gh that prints its arguments, one to a line."""
    real = tmp_path / "real-gh"
    real.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    real.chmod(0o755)
    text = SHIM.read_text(encoding="utf-8")
    assert text.count("/usr/local/libexec/gh") >= 1
    shim = tmp_path / "gh"
    shim.write_text(text.replace("exec /usr/local/libexec/gh", f"exec {real}"), encoding="utf-8")
    env = {"PATH": "/usr/bin:/bin", "GH_TOKEN": "x", "SRE_GITHUB_TOKEN_FILE": str(tmp_path / "none")}

    def call(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["sh", str(shim), *args], env=env, capture_output=True, text=True, check=False)

    return call


VIEW = ("issue", "view", "7", "--json", "number")


@pytest.mark.parametrize(
    "args",
    [
        (*VIEW, "--jq", "env.GH_TOKEN"),
        (*VIEW, "--jq", "env"),
        (*VIEW, "--jq", "$ENV.GH_TOKEN"),
        (*VIEW, "--jq", "[env|to_entries[]|.value|explode]"),
        (*VIEW, "--jq", '.number|"\\(env)"'),
        (*VIEW, "--jq", ".number\n|\nenv\n"),
        (*VIEW, "--jq=env.GH_TOKEN"),
        (*VIEW, "--jq=$ENV"),
        (*VIEW, "-q", "env"),
        (*VIEW, "-qenv"),
        (*VIEW, "-q=env"),
        (*VIEW, "-qenv.GH_TOKEN"),
        (*VIEW, "-q$ENV"),
        (*VIEW, "-cqenv"),
        (*VIEW, "-cq", "env"),
        ("--jq", "env", *VIEW),
        ("api", "/user", "--jq", "env"),
        ("api", "/user", "-iq", "env"),
        (*VIEW, "--jq", ".number", "--jq", "env"),
        (*VIEW, "--jq", "--jq", "env"),
    ],
)
def test_a_filter_that_reads_the_environment_is_refused(gh, args):
    done = gh(*args)
    assert (done.returncode, done.stdout) == (5, ""), args
    assert "may not read the environment" in done.stderr


@pytest.mark.parametrize(
    "args",
    [
        (*VIEW, "--jq", ".number"),
        (*VIEW, "--jq", ".environment, .envs, .my_env, .ENVIRONMENT"),
        ("issue", "list", "--search", "env in:title", "--json", "title", "--jq", ".[].title"),
        ("issue", "create", "--title", "env is not set", "--body", "a\n\nb $ENV"),
        ("api", "graphql", "-f", "query={ viewer { login } }"),
        ("auth", "git-credential", "get"),
        ("issue", "comment", "7", "--body", ""),
        (),
    ],
)
def test_every_other_call_reaches_gh_unchanged(gh, args):
    done = gh(*args)
    assert done.returncode == 0, done.stderr
    assert done.stdout == "".join(f"{arg}\n" for arg in args or ("",))
