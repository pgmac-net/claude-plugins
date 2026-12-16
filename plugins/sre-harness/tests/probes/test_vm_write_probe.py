"""Tests for probes/vm_write_probe.py (ansible#391). SSH is mocked.

The guest-side script (sre-vm-write-probe.sh) is provisioned by the site and tested there.

Run: uv run --with pytest pytest tests/probes/test_vm_write_probe.py
"""

# pylint: disable=missing-function-docstring
import importlib.util
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "probes" / "vm_write_probe.py"
SPEC = importlib.util.spec_from_file_location("vm_write_probe", SCRIPT)
vm_write_probe = importlib.util.module_from_spec(SPEC)
sys.modules["vm_write_probe"] = vm_write_probe
SPEC.loader.exec_module(vm_write_probe)  # type: ignore[union-attr]


def make_cfg(**overrides):
    base = {
        "guests": {"guest01": "guest01.example"},
        "key": "/k",
        "known_hosts": "/kh",
        "deadline": 0.5,
    }
    base.update(overrides)
    return vm_write_probe.Config(**base)


def fake_runner(reply=None, returncode=0, stderr="", exc=None):
    """A subprocess.run stand-in that echoes the token unless told otherwise."""
    seen = {}

    def run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        if exc is not None:
            raise exc
        token = cmd[-1]
        out = f"OK {token}\n" if reply is None else reply
        return subprocess.CompletedProcess(cmd, returncode, out, stderr)

    run.seen = seen
    return run


# --- prober -------------------------------------------------------------------


def test_success_needs_exit_0_and_own_token():
    result = vm_write_probe.run_probe(make_cfg(), "guest01.example", fake_runner())
    assert result.ok


def test_replayed_or_foreign_token_fails():
    runner = fake_runner(reply="OK " + "0" * 32 + "\n")
    result = vm_write_probe.run_probe(make_cfg(), "guest01.example", runner)
    assert not result.ok
    assert "unexpected reply" in result.detail


def test_nonzero_exit_fails_with_reason():
    runner = fake_runner(reply="ERR write: Read-only file system\n", returncode=1)
    result = vm_write_probe.run_probe(make_cfg(), "guest01.example", runner)
    assert not result.ok
    assert "Read-only" in result.detail


def test_ssh_error_reason_comes_from_stderr():
    runner = fake_runner(reply="", returncode=255, stderr="Host key verification failed.\n")
    result = vm_write_probe.run_probe(make_cfg(), "guest01.example", runner)
    assert not result.ok
    assert "Host key verification failed" in result.detail


def test_timeout_fails():
    runner = fake_runner(exc=subprocess.TimeoutExpired("ssh", 0.5))
    result = vm_write_probe.run_probe(make_cfg(), "guest01.example", runner)
    assert not result.ok
    assert "no answer within" in result.detail


def test_missing_ssh_binary_fails():
    runner = fake_runner(exc=FileNotFoundError("ssh"))
    result = vm_write_probe.run_probe(make_cfg(), "guest01.example", runner)
    assert not result.ok


def test_real_deadline_kills_a_hung_command():
    cfg = make_cfg(deadline=0.3)

    def run(_cmd, **kwargs):
        kwargs.pop("check", None)
        return subprocess.run(["sleep", "5"], check=False, **kwargs)

    result = vm_write_probe.run_probe(cfg, "guest01.example", run)
    assert not result.ok
    assert result.duration < 2


def test_ssh_command_pins_trust_and_identity():
    runner = fake_runner()
    vm_write_probe.run_probe(make_cfg(), "guest01.example", runner)
    cmd = runner.seen["cmd"]
    joined = " ".join(cmd)
    assert cmd[:3] == ["ssh", "-F", "/dev/null"]
    for opt in (
        "StrictHostKeyChecking=yes",
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "UserKnownHostsFile=/kh",
        "GlobalKnownHostsFile=/dev/null",
    ):
        assert opt in joined
    assert cmd[-2] == "guest01.example"
    assert len(cmd[-1]) == 32
    assert runner.seen["kwargs"]["stdin"] is subprocess.DEVNULL


def test_tokens_are_fresh():
    runner = fake_runner()
    cfg = make_cfg()
    vm_write_probe.run_probe(cfg, "h", runner)
    first = runner.seen["cmd"][-1]
    vm_write_probe.run_probe(cfg, "h", runner)
    assert runner.seen["cmd"][-1] != first


def test_render():
    text = vm_write_probe.render(vm_write_probe.ProbeResult(True, "ok", 0.25))
    assert "probe_success 1\n" in text
    assert "probe_duration_seconds 0.250000\n" in text
    text = vm_write_probe.render(vm_write_probe.ProbeResult(False, "x", 1))
    assert "probe_success 0\n" in text


def test_parse_args_and_guest_format():
    cfg = vm_write_probe.parse_args(
        ["--guest", "guest01=guest01.example", "--guest", "a=b", "--key", "k", "--known-hosts", "kh"]
    )
    assert cfg.guests == {"guest01": "guest01.example", "a": "b"}
    with pytest.raises(SystemExit):
        vm_write_probe.parse_args(["--guest", "nohost", "--key", "k", "--known-hosts", "kh"])


# --- HTTP ---------------------------------------------------------------------


@pytest.fixture(name="server")
def fixture_server():
    cfg = make_cfg(guests={"guest01": "guest01.example"})
    runner = fake_runner()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), vm_write_probe.make_handler(cfg, runner))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", runner
    httpd.shutdown()
    httpd.server_close()


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310 - a local test server
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def test_http_probe_known_target(server):
    base, runner = server
    code, body = get(f"{base}/probe?target=guest01")
    assert code == 200
    assert "probe_success 1" in body
    assert runner.seen["cmd"][-2] == "guest01.example"


@pytest.mark.parametrize("query", ["target=hypervisor", "target=guest01.example", "", "target=guest01&target=guest02"])
def test_http_refuses_targets_not_on_the_list(server, query):
    base, runner = server
    code, _ = get(f"{base}/probe?{query}")
    assert code == 400
    assert "cmd" not in runner.seen


def test_http_other_paths(server):
    base, _ = server
    assert get(f"{base}/healthz")[0] == 200
    assert get(f"{base}/metrics")[0] == 404
