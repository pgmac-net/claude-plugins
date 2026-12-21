"""Whether the cluster can be read, as '/sre status' says it (homelabia#624, ADR 0037)."""

from __future__ import annotations

import json
import os
import stat

import pytest

from sre_gateway import cluster

ACCOUNT = "system:serviceaccount:observability:sre-harness-triage"


def whoami(username: str) -> str:
    return json.dumps({"kind": "SelfSubjectReview", "status": {"userInfo": {"username": username}}})


def kubeconfig(tmp_path, text="apiVersion: v1\nkind: Config\n"):
    path = tmp_path / "kubeconfig"
    path.write_text(text, encoding="utf-8")
    return str(path)


def fake_kubectl(tmp_path, body: str) -> str:
    """A kubectl on PATH that records its arguments and runs body. Returns the PATH."""
    folder = tmp_path / "bin"
    folder.mkdir()
    script = folder / "kubectl"
    script.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{tmp_path}/args"\n{body}\n', encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return f"{folder}{os.pathsep}/usr/bin{os.pathsep}/bin"


# --- configured -----------------------------------------------------------------------------


def test_not_configured_without_a_kubeconfig(tmp_path):
    assert not cluster.configured({})
    assert not cluster.configured({"KUBECONFIG": "  "})
    assert not cluster.configured({"KUBECONFIG": str(tmp_path / "missing")})
    # A site without a cluster mounts the file empty.
    assert not cluster.configured({"KUBECONFIG": kubeconfig(tmp_path, "")})
    # Docker makes a directory where a missing file was to be bind-mounted.
    (tmp_path / "made-by-docker").mkdir()
    assert not cluster.configured({"KUBECONFIG": str(tmp_path / "made-by-docker")})


def test_configured_with_a_kubeconfig(tmp_path):
    assert cluster.configured({"KUBECONFIG": kubeconfig(tmp_path)})


# --- what one answer means ------------------------------------------------------------------


def test_a_working_token_names_its_identity():
    assert cluster.classify(0, whoami(ACCOUNT), "") == f"reachable as {ACCOUNT}"


def test_anonymous_is_not_a_working_credential():
    assert "anonymous" in cluster.classify(0, whoami("system:anonymous"), "")
    assert "reachable as" not in cluster.classify(0, whoami("system:anonymous"), "")


def test_an_identity_is_cut_to_the_characters_a_username_has():
    said = cluster.classify(0, whoami("evil<@U123>|`x` *bold* https://example.test/" + "a" * 300), "")
    name = said.removeprefix("reachable as ")
    assert all(ch not in name for ch in "<>|`* /")
    assert len(said) <= len("reachable as ") + cluster.USERNAME_LIMIT


def test_an_answer_that_is_not_json_is_said_plainly():
    assert cluster.classify(0, "not json", "") == "reachable, but the answer could not be read"
    assert cluster.classify(0, json.dumps({"status": {}}), "") == "reachable, but the answer could not be read"


@pytest.mark.parametrize(
    ("stderr", "phrase"),
    [
        ("error: You must be logged in to the server (Unauthorized)", "token rejected (401 Unauthorized)"),
        ('Error from server (Forbidden): selfsubjectreviews is forbidden: User "x"', "forbidden (403)"),
        ("Unable to connect to the server: tls: failed to verify certificate: x509: unknown authority", "TLS"),
        (
            "Unable to connect to the server: dial tcp 192.0.2.10:16443: connect: connection refused",
            "unreachable (connection refused)",
        ),
        ("Unable to connect to the server: dial tcp 192.0.2.10:16443: connect: no route to host", "no route"),
        ("dial tcp: lookup api.example.test on 127.0.0.11:53: no such host", "name not resolved"),
        ("Unable to connect to the server: dial tcp 192.0.2.10:16443: i/o timeout", "slow (no answer in 10s)"),
        (
            "Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded)",
            "slow (no answer in 10s)",
        ),
        ("context deadline exceeded", "slow (no answer in 10s)"),
        ("Unable to connect to the server: net/http: TLS handshake timeout (timed out)", "slow (no answer in 10s)"),
        ("something nobody expected at https://192.0.2.10:16443/apis", "unreachable"),
    ],
)
def test_a_failure_is_one_fixed_phrase_and_never_the_address(stderr, phrase):
    said = cluster.classify(1, "", stderr)
    assert phrase in said
    assert "192.0.2" not in said and "16443" not in said and "http" not in said and "lookup" not in said


# --- asking the API --------------------------------------------------------------------------


async def test_not_configured_runs_nothing(tmp_path):
    path = fake_kubectl(tmp_path, "exit 0")
    assert await cluster.state({"PATH": path}) == cluster.NOT_CONFIGURED
    assert not (tmp_path / "args").exists()


async def test_it_asks_who_the_credential_is_with_a_short_timeout(tmp_path):
    path = fake_kubectl(tmp_path, f"echo '{whoami(ACCOUNT)}'")
    env = {"PATH": path, "KUBECONFIG": kubeconfig(tmp_path)}
    assert await cluster.state(env) == f"reachable as {ACCOUNT}"
    args = (tmp_path / "args").read_text(encoding="utf-8").split()
    assert args == ["auth", "whoami", "-o", "json", f"--request-timeout={cluster.TIMEOUT_SECONDS}s"]


async def test_a_refusal_is_reported_not_raised(tmp_path):
    path = fake_kubectl(tmp_path, 'echo "error: You must be logged in to the server (Unauthorized)" >&2; exit 1')
    env = {"PATH": path, "KUBECONFIG": kubeconfig(tmp_path)}
    assert await cluster.state(env) == "token rejected (401 Unauthorized)"


async def test_a_kubectl_that_hangs_is_cut_off(tmp_path, monkeypatch):
    monkeypatch.setattr(cluster, "TIMEOUT_SECONDS", 0)
    monkeypatch.setattr(cluster, "GRACE_SECONDS", 0.2)
    path = fake_kubectl(tmp_path, "exec sleep 30")
    env = {"PATH": path, "KUBECONFIG": kubeconfig(tmp_path)}
    assert await cluster.state(env) == "slow (no answer in 0s)"


async def test_a_kubectl_that_times_out_itself_is_slow_too(tmp_path):
    error = "Unable to connect to the server: dial tcp 192.0.2.10:16443: i/o timeout"
    path = fake_kubectl(tmp_path, f'echo "{error}" >&2; exit 1')
    env = {"PATH": path, "KUBECONFIG": kubeconfig(tmp_path)}
    assert await cluster.state(env) == "slow (no answer in 10s)"


def test_the_cap_is_long_enough_for_a_cold_start_on_a_busy_disk():
    assert cluster.TIMEOUT_SECONDS == 10
    assert cluster.slow() == "slow (no answer in 10s)"


def test_only_a_timeout_is_slow():
    for stderr in (
        "connect: connection refused",
        "connect: no route to host",
        "lookup api: no such host",
        "x509: certificate signed by unknown authority",
    ):
        assert cluster.classify(1, "", stderr).startswith("unreachable"), stderr


async def test_no_kubectl_is_said(tmp_path):
    env = {"PATH": str(tmp_path / "empty"), "KUBECONFIG": kubeconfig(tmp_path)}
    assert await cluster.state(env) == "kubectl is not installed"


# --- what the agent is told when kube_read.py cannot connect (homelabia#659) ---------------------


def test_a_timeout_is_a_retry_and_a_look_at_the_host_never_an_outage():
    from sre_gateway import prompts  # noqa: PLC0415  pylint: disable=import-outside-toplevel

    for text in (prompts.SYSTEM_APPEND, prompts.QUESTION_APPEND):
        flat = " ".join(text.split())
        assert "(refused, no route, unauthorised), say the cluster API is unreachable, do not retry it" in flat
        assert "If it times out, the API is slow to answer, not down: retry the read once." in flat
        assert "check the load on the host you run on" in flat
        assert "(refused, timeout, unauthorised)" not in flat
