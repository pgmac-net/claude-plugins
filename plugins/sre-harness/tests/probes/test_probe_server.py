"""probe_server: the answers Alloy scrapes, and the start and stop the probes share (homelabia#717)."""

# pylint: disable=missing-function-docstring,import-error
import logging
import signal
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import ThreadingHTTPServer

import probe_server
import pytest


@pytest.fixture(name="ask")
def fixture_ask():
    """Serve one handler on loopback; returns ask(path) -> (status, content type, body)."""
    servers = []

    def start(handler):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        servers.append(server)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

        def ask(path):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}{path}", timeout=5) as got:
                    return got.status, got.headers["Content-Type"], got.read().decode()
            except urllib.error.HTTPError as exc:
                return exc.code, exc.headers["Content-Type"], exc.read().decode()

        return ask

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def test_metrics_are_served_only_at_their_path_and_only_once_there_are_some(ask, capfd):
    text = [None]
    get = ask(probe_server.metrics_handler(lambda: text[0]))
    assert get("/metrics") == (503, None, "")
    text[0] = "probe_success 1\n"
    assert get("/metrics") == (200, "text/plain; version=0.0.4", "probe_success 1\n")
    assert get("/other") == (404, None, "")
    assert capfd.readouterr().err == "", "requests are not logged"


def test_options_take_their_name_type_and_default_from_the_config():
    @dataclass
    class Config:
        listen: str = "127.0.0.1"
        stale_after: float = 150.0
        port: int = 9470

    parser = probe_server.config_parser("Probe things.\n\nAt length.", Config())
    assert parser.description == "Probe things."
    assert Config(**vars(parser.parse_args([]))) == Config()
    assert Config(**vars(parser.parse_args(["--stale-after", "9", "--port", "1"]))) == Config("127.0.0.1", 9.0, 1)


def test_a_cycle_reads_as_passing_only_while_it_is_fresh(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(probe_server.time, "monotonic", lambda: clock[0])
    last = probe_server.LastCycle()
    assert last.render("About.", 10) is None
    last.keep(True, 1.5)
    clock[0] = 110.0
    assert last.render("About.", 10) == (
        "# HELP probe_success About.\n# TYPE probe_success gauge\nprobe_success 1\n"
        "# HELP probe_duration_seconds Duration of the last finished probe cycle.\n"
        "# TYPE probe_duration_seconds gauge\nprobe_duration_seconds 1.500\n"
    )
    clock[0] = 110.1
    assert "\nprobe_success 0\n" in last.render("About.", 10)
    last.keep(False, 0.1)
    assert "\nprobe_success 0\n" in last.render("About.", 10)


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_stops_the_loop_then_cleans_up(number, caplog):
    stops = []
    stopped_at_cleanup = []
    looping = threading.Event()

    def loop(stop):
        stops.append(stop)
        looping.set()

    def cleanup():
        stopped_at_cleanup.append(stops[0].is_set())

    log = logging.getLogger("test-probe-server")
    caplog.set_level(logging.INFO, log.name)
    before = {n: signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGINT)}
    server = ThreadingHTTPServer(("127.0.0.1", 0), probe_server.metrics_handler(lambda: None))
    threading.Thread(target=lambda: looping.wait(5) and signal.raise_signal(number), daemon=True).start()
    try:
        probe_server.serve(server, loop, log, "/metrics", cleanup)
    finally:
        server.server_close()
        for n, handler in before.items():
            signal.signal(n, handler)
    assert stopped_at_cleanup == [True], "cleaned up once, after the loop was told to stop"
    assert [r.getMessage() for r in caplog.records] == [
        f"serving /metrics on 127.0.0.1:{server.server_port}",
        "stopped",
    ]
