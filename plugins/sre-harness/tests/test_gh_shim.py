"""The gateway image's gh shim (homelabia#623, ADR 0038): it reads the minted token on every call."""

from __future__ import annotations

import subprocess
from pathlib import Path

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
