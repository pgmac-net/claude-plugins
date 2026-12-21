"""The writer App's token minter: its own container, the only one that can read the App's key (ADR 0038).

`sre-github-minter` mints an installation token for the writer App, narrowed to the site's
repositories and to the four permissions the gateway needs, and writes it to a directory the
gateway mounts read-only. It mints again every REFRESH_SECONDS (tokens last an hour), so a
reader always finds one with at least half an hour left. A failed mint is retried with backoff
and the previous token stays in place until it expires: GitHub being down for a few minutes
does not take the gateway's writes away.

Two files, each replaced atomically (written beside, then renamed):
  token       the token itself, nothing else; read by the gh shim on every call
  token.json  no secret: expiry, mint time, the bot's login, the repositories and permissions,
              for `/sre status`

The token's value is never logged; GitHubAppError messages carry no credential.

  sre-github-minter                one loop, forever (the compose service)
  sre-github-minter --once         mint once and exit (0 written, 1 failed)
  sre-github-minter --healthcheck  0 when token.json says the token has 10+ minutes left
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PLUGIN_ROOT = Path(os.environ.get("SRE_HARNESS_PLUGIN") or Path(__file__).resolve().parents[3]).resolve()
sys.path.insert(0, str(PLUGIN_ROOT / "scripts"))
import github_app  # noqa: E402  pylint: disable=wrong-import-position,import-error

log = logging.getLogger("sre_gateway.minter")

TOKEN_DIR_ENV = "SRE_GITHUB_TOKEN_DIR"  # noqa: S105 - a variable name
APP_ID_ENV = "SRE_GITHUB_APP_ID"
INSTALLATION_ENV = "SRE_GITHUB_INSTALLATION_ID"
REPOSITORIES_ENV = "SRE_GITHUB_REPOSITORIES"
KEY_FILE_ENV = "SRE_GITHUB_APP_KEY_FILE"
API_ENV = "SRE_GITHUB_API"

DEFAULT_TOKEN_DIR = "/run/sre-github"  # noqa: S105 - a path
DEFAULT_KEY_FILE = "/run/secrets/github-app-key"
TOKEN_FILE = "token"  # noqa: S105 - a file name
META_FILE = "token.json"

# What the gateway writes with: issues and their comments, branches and API commits, pull requests.
PERMISSIONS = {"contents": "write", "issues": "write", "pull_requests": "write", "metadata": "read"}
REFRESH_SECONDS = 30 * 60
RETRY_SECONDS = (30, 60, 120, 300)
HEALTHY_SECONDS = 10 * 60


class MinterError(RuntimeError):
    """The minter is not configured."""


@dataclass(frozen=True)
class Settings:
    """Where the key and the token live, and what the token is narrowed to."""

    app: github_app.App
    installation: int
    repositories: tuple[str, ...]
    folder: Path

    @classmethod
    def from_env(cls, env: dict[str, str]) -> Settings:
        missing = [name for name in (APP_ID_ENV, INSTALLATION_ENV, REPOSITORIES_ENV) if not env.get(name, "").strip()]
        if missing:
            raise MinterError(f"set {', '.join(missing)}")
        key = env.get(KEY_FILE_ENV, "").strip() or DEFAULT_KEY_FILE
        if not Path(key).is_file():
            raise MinterError(f"no App key at {key}")
        try:
            installation = int(env[INSTALLATION_ENV])
        except ValueError:
            raise MinterError(f"{INSTALLATION_ENV} is not a number") from None
        repositories = tuple(sorted({r.strip() for r in env[REPOSITORIES_ENV].split(",") if r.strip()}))
        if any("/" in r for r in repositories):
            raise MinterError(f"{REPOSITORIES_ENV} lists repository names, not owner/name")
        return cls(
            app=github_app.App(env[APP_ID_ENV].strip(), key, env.get(API_ENV, "").strip() or github_app.API),
            installation=installation,
            repositories=repositories,
            folder=Path(env.get(TOKEN_DIR_ENV, "").strip() or DEFAULT_TOKEN_DIR),
        )


def _replace(folder: Path, name: str, text: str, mode: int) -> None:
    """Write folder/name atomically with this mode: a reader sees the old file or the new one, never half."""
    handle, temporary = tempfile.mkstemp(dir=folder, prefix=f".{name}.")
    try:
        os.fchmod(handle, mode)
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(text)
        os.replace(temporary, folder / name)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def bot_login(app: github_app.App, now: float) -> str:
    """The App's bot account, as commits and comments name it: '<slug>[bot]'."""
    return f"{github_app.request('GET', f'{app.api}/app', app.jwt(now))['slug']}[bot]"


def mint(settings: Settings, now: float, login: str) -> github_app.Token:
    """Mint one token and write both files. Raises GitHubAppError; on failure the old files stay."""
    token = settings.app.token(
        settings.installation, now, repositories=list(settings.repositories), permissions=PERMISSIONS
    )
    if sorted(token.repositories) != list(settings.repositories):
        # GitHub narrows to what the installation covers; a repository it dropped is a misconfiguration.
        raise github_app.GitHubAppError(
            f"the token covers {sorted(token.repositories)}, not {list(settings.repositories)}: "
            "install the App on every repository listed"
        )
    _replace(settings.folder, TOKEN_FILE, token.value, 0o640)
    meta = {
        "login": login,
        "minted_at": now,
        "expires_at": token.expires_at,
        "repositories": token.repositories,
        "permissions": token.permissions,
    }
    _replace(settings.folder, META_FILE, json.dumps(meta, sort_keys=True) + "\n", 0o644)
    return token


def read_meta(folder: Path) -> dict[str, Any] | None:
    """token.json, or None when it is missing or unreadable."""
    try:
        meta = json.loads((folder / META_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return meta if isinstance(meta, dict) else None


def healthy(folder: Path, now: float) -> bool:
    meta = read_meta(folder)
    return meta is not None and float(meta.get("expires_at", 0)) - now >= HEALTHY_SECONDS


def run(
    settings: Settings,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    rounds: int | None = None,
) -> None:
    """Mint, then sleep REFRESH_SECONDS; after a failure retry sooner, backing off. 'rounds' bounds it for tests."""
    login = ""
    failures = 0
    done = 0
    while rounds is None or done < rounds:
        done += 1
        try:
            if not login:
                login = bot_login(settings.app, clock())
            token = mint(settings, clock(), login)
        except (github_app.GitHubAppError, OSError) as exc:
            delay = RETRY_SECONDS[min(failures, len(RETRY_SECONDS) - 1)]
            failures += 1
            log.error("mint failed (%d in a row), retrying in %ds: %s", failures, delay, exc)
            sleep(delay)
            continue
        failures = 0
        log.info(
            "minted a token as %s for %s, expires in %d min",
            login,
            ", ".join(token.repositories),
            int((token.expires_at - clock()) / 60),
        )
        sleep(REFRESH_SECONDS)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sre-github-minter", description=__doc__.split("\n", 1)[0])
    parser.add_argument("--once", action="store_true", help="mint once and exit")
    parser.add_argument("--healthcheck", action="store_true", help="exit 0 when the written token has 10+ min left")
    args = parser.parse_args(argv)
    folder = Path(os.environ.get(TOKEN_DIR_ENV, "").strip() or DEFAULT_TOKEN_DIR)
    if args.healthcheck:
        return 0 if healthy(folder, time.time()) else 1
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        settings = Settings.from_env(dict(os.environ))
    except MinterError as exc:
        log.error("not configured: %s", exc)
        return 2
    if args.once:
        try:
            mint(settings, time.time(), bot_login(settings.app, time.time()))
        except (github_app.GitHubAppError, OSError) as exc:
            log.error("mint failed: %s", exc)
            return 1
        return 0
    run(settings)
    return 0


if __name__ == "__main__":
    sys.exit(main())
