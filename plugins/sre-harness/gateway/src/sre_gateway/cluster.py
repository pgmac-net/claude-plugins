"""Whether the cluster can be read, for '/sre status' (homelabia#624, ADR 0037).

The gateway never needs the cluster to start: it monitors that cluster, so it must come up, and
say so, while the API is down. This asks once per '/sre status', with `kubectl auth whoami`. Any
authenticated identity may call it, and it names who the credential is, so it tells a working
token from a rejected one. A health endpoint such as /readyz answers anyone and could not.

The answer is one of a few fixed phrases. No address, URL or raw error text is shown: the line is
posted to chat. The identity is the API's own answer, cut to the characters a username has.

A timeout says "slow", not "unreachable" (homelabia#659). A cold kubectl start or the exec stalls
behind a busy disk after a reboot and overruns a short cap while the cluster is healthy, and a
refused connection, a missing route or a rejected certificate is a different thing. The cap is
long enough for a cold start on a loaded host; both ways of timing out say the same phrase.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import stat
from pathlib import Path

TIMEOUT_SECONDS = 10
GRACE_SECONDS = 2
NOT_CONFIGURED = "not configured"
ANONYMOUS = "system:anonymous"
USERNAME = re.compile(r"[^A-Za-z0-9:._@-]")
USERNAME_LIMIT = 120
# kubectl's error text -> what the line says. First match wins, then a timeout, then 'unreachable'.
FAILURES = (
    (re.compile(r"Unauthorized|\b401\b"), "token rejected (401 Unauthorized)"),
    (re.compile(r"[Ff]orbidden|\b403\b"), "reachable, but the request was forbidden (403)"),
    (re.compile(r"x509|certificate"), "unreachable (TLS certificate not trusted)"),
    (re.compile(r"connection refused"), "unreachable (connection refused)"),
    (re.compile(r"no route to host|network is unreachable"), "unreachable (no route)"),
    (re.compile(r"no such host|server misbehaving"), "unreachable (name not resolved)"),
)
# kubectl gave up waiting. Not a failure of the cluster: see the module docstring.
TIMED_OUT = re.compile(r"i/o timeout|deadline exceeded|Client\.Timeout|timed out")


def configured(env: dict[str, str] | None = None) -> bool:
    """A cluster is configured when KUBECONFIG names a non-empty regular file.

    A site without one mounts it empty. A directory does not count: Docker makes one when the file
    to bind-mount is missing.
    """
    env = dict(os.environ) if env is None else env
    path = env.get("KUBECONFIG", "").strip()
    if not path:
        return False
    try:
        info = Path(path).stat()
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_size > 0


def slow() -> str:
    """The phrase for a cluster that did not answer within the cap. The number is the cap, never error text."""
    return f"slow (no answer in {TIMEOUT_SECONDS}s)"


def classify(returncode: int, stdout: str, stderr: str) -> str:
    """The status phrase for one `kubectl auth whoami -o json` run."""
    if returncode == 0:
        try:
            username = json.loads(stdout)["status"]["userInfo"]["username"]
        except (ValueError, KeyError, TypeError):
            return "reachable, but the answer could not be read"
        username = USERNAME.sub("", str(username))[:USERNAME_LIMIT]
        if not username or username == ANONYMOUS:
            return "reachable, but no credential was accepted (anonymous)"
        return f"reachable as {username}"
    for pattern, phrase in FAILURES:
        if pattern.search(stderr):
            return phrase
    if TIMED_OUT.search(stderr):
        return slow()
    return "unreachable"


async def state(env: dict[str, str] | None = None) -> str:
    """Ask the API who the gateway is. Never raises: every failure is a phrase."""
    env = dict(os.environ) if env is None else env
    if not configured(env):
        return NOT_CONFIGURED
    kubectl = shutil.which("kubectl", path=env.get("PATH"))
    if kubectl is None:
        return "kubectl is not installed"
    try:
        process = await asyncio.create_subprocess_exec(
            kubectl,
            "auth",
            "whoami",
            "-o",
            "json",
            f"--request-timeout={TIMEOUT_SECONDS}s",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
    except OSError:
        return "kubectl could not be run"
    try:
        out, err = await asyncio.wait_for(process.communicate(), TIMEOUT_SECONDS + GRACE_SECONDS)
    except TimeoutError:
        process.kill()
        await process.wait()
        return slow()
    return classify(process.returncode or 0, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))
