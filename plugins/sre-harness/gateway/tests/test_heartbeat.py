"""The liveness heartbeat: written only while Slack is connected, judged stale by the container healthcheck."""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

from sre_gateway import __main__ as gateway_main
from sre_gateway import heartbeat, slack


def test_a_fresh_beat_is_healthy(tmp_path):
    path = tmp_path / "gateway" / heartbeat.FILE
    heartbeat.beat(path, 1000)
    assert heartbeat.age(path, 1030) == 30
    assert heartbeat.healthy(path, 1030)[0]


def test_a_stale_beat_is_unhealthy(tmp_path):
    path = tmp_path / heartbeat.FILE
    heartbeat.beat(path, 1000)
    ok, line = heartbeat.healthy(path, 1000 + heartbeat.STALE_SECONDS + 1)
    assert not ok and "limit 120s" in line


def test_no_beat_or_a_garbled_one_is_unhealthy(tmp_path):
    path = tmp_path / heartbeat.FILE
    assert heartbeat.healthy(path, 0) == (False, "unhealthy: no heartbeat yet")
    path.write_text("not a time", encoding="utf-8")
    assert not heartbeat.healthy(path, 0)[0]


def test_the_healthcheck_reads_only_the_state_dir(tmp_path, capsys):
    """No site, no tokens: the healthcheck must work in an environment that has neither."""
    env = {"SRE_GATEWAY_STATE": str(tmp_path)}
    assert gateway_main.healthcheck(env) == 1
    heartbeat.beat(tmp_path / heartbeat.FILE, time.time())
    assert gateway_main.healthcheck(env) == 0
    assert "healthy" in capsys.readouterr().out


def test_the_healthcheck_flag_needs_no_configuration(tmp_path, monkeypatch):
    monkeypatch.setenv("SRE_GATEWAY_STATE", str(tmp_path))
    monkeypatch.delenv("SRE_HARNESS_SITE", raising=False)
    heartbeat.beat(tmp_path / heartbeat.FILE, time.time())
    assert gateway_main.main(["--healthcheck"]) == 0


class FakeSocketClient:
    def __init__(self, connected: bool):
        self.connected = connected

    async def is_connected(self) -> bool:
        return self.connected


def beating_adapter(path, connected):
    adapter = slack.SlackAdapter.__new__(slack.SlackAdapter)
    adapter._heartbeat_file = path  # pylint: disable=protected-access
    adapter._stopped = asyncio.Event()  # pylint: disable=protected-access
    adapter._socket = SimpleNamespace(client=FakeSocketClient(connected))  # pylint: disable=protected-access
    return adapter


async def test_the_adapter_beats_while_connected(tmp_path):
    path = tmp_path / heartbeat.FILE
    adapter = beating_adapter(path, connected=True)
    task = asyncio.create_task(adapter._beat())  # pylint: disable=protected-access
    await asyncio.sleep(0.05)
    adapter._stopped.set()  # pylint: disable=protected-access
    await asyncio.wait_for(task, 1)
    assert heartbeat.healthy(path, time.time())[0]


async def test_the_adapter_does_not_beat_while_disconnected(tmp_path):
    path = tmp_path / heartbeat.FILE
    adapter = beating_adapter(path, connected=False)
    task = asyncio.create_task(adapter._beat())  # pylint: disable=protected-access
    await asyncio.sleep(0.05)
    adapter._stopped.set()  # pylint: disable=protected-access
    await asyncio.wait_for(task, 1)
    assert not path.exists()


def test_the_gateway_process_can_be_made_non_dumpable():
    """Run in a child: the flag would otherwise stick to the test process."""
    import subprocess  # noqa: PLC0415  pylint: disable=import-outside-toplevel
    import sys  # noqa: PLC0415  pylint: disable=import-outside-toplevel

    code = (
        "import ctypes, sys\n"
        "from sre_gateway import __main__ as m\n"
        "assert m.not_dumpable() is sys.platform.startswith('linux')\n"
        "if sys.platform.startswith('linux'):\n"
        "    libc = ctypes.CDLL(None)\n"
        "    assert libc.prctl(3, 0, 0, 0, 0) == 0, 'PR_GET_DUMPABLE should be 0'\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)  # noqa: S603  (a fixed argv)
