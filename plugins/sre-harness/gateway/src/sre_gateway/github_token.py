"""Whether the gateway has a GitHub token to write with, for '/sre status' (homelabia#623, ADR 0038).

The token minter writes the writer App's token and, beside it, token.json: who the token acts as,
when it was minted and when it expires. This reads token.json only, never the token, and makes
no request: status must answer while GitHub is down. The answer is one of a few fixed phrases;
the login is cut to the characters a GitHub login has.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

TOKEN_FILE_ENV = "SRE_GITHUB_TOKEN_FILE"  # noqa: S105 - a variable name
META_FILE = "token.json"
NOT_CONFIGURED = "not configured"
LOGIN = re.compile(r"[^A-Za-z0-9\[\]_.-]")
LOGIN_LIMIT = 60


def _minutes(seconds: float) -> str:
    minutes = int(seconds // 60)
    return f"{minutes // 60}h {minutes % 60}m" if minutes >= 60 else f"{minutes}m"


def state(env: dict[str, str] | None = None, now: float = 0.0) -> str:
    """The GitHub line: not configured, no token, token expired, or who the token acts as and for how long."""
    env = dict(os.environ) if env is None else env
    token_file = env.get(TOKEN_FILE_ENV, "").strip()
    if not token_file:
        return NOT_CONFIGURED
    try:
        meta = json.loads((Path(token_file).parent / META_FILE).read_text(encoding="utf-8"))
        expires = float(meta["expires_at"])
        minted = float(meta["minted_at"])
    except (OSError, ValueError, KeyError, TypeError):
        return "no token (is the token minter running?)"
    if expires <= now:
        return f"token expired {_minutes(now - expires)} ago (the minter has not refreshed it)"
    login = LOGIN.sub("", str(meta.get("login", "")))[:LOGIN_LIMIT] or "the writer App"
    return f"token as {login}, minted {_minutes(max(now - minted, 0))} ago, {_minutes(expires - now)} left"
