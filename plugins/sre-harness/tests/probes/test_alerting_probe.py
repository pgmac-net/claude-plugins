"""Tests for probes/alerting_probe.py (ansible#385).

Run: uv run --with pytest pytest tests/probes/test_alerting_probe.py
"""

# pylint: disable=missing-function-docstring
import importlib.util
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "probes" / "alerting_probe.py"
SENDER = Path(__file__).resolve().parents[2] / "probes" / "send_alerting_canary.sh"
# alerting_probe imports nagios_cgi from its own directory, as it does in the image.
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("alerting_probe", SCRIPT)
alerting_probe = importlib.util.module_from_spec(SPEC)
sys.modules["alerting_probe"] = alerting_probe
SPEC.loader.exec_module(alerting_probe)  # type: ignore[union-attr]

NOW = 1795400000

STATUS = """info {
\tcreated={created}
\t}

servicestatus {
\thost_name=prober
\tservice_description=Boot partition
\tlast_check=1795399000
\t}

servicestatus {
\thost_name=prober
\tservice_description=alerting-canary
\tcurrent_state=0
\tlast_check={last_check}
\t}

servicestatus {
\thost_name=nas
\tservice_description=alerting-canary
\tlast_check=1
\t}
"""


def status_text(last_check=NOW - 30, created=NOW - 10):
    return STATUS.replace("{last_check}", str(last_check)).replace("{created}", str(created))


def make_probe(tmp_path, last_check=NOW - 30, slack=NOW - 600, zulip=NOW - 600, created=NOW - 10):
    status = tmp_path / "status.dat"
    status.write_text(status_text(last_check, created))
    records = tmp_path / "sre-canary"
    records.mkdir()
    for name, epoch in (("slack", slack), ("zulip", zulip)):
        if epoch is not None:
            (records / f"{name}.last").write_text(f"{epoch}\n")
    cfg = alerting_probe.Config(status_file=str(status), record_dir=str(records))
    return alerting_probe.AlertingProbe(cfg, clock=lambda: NOW)


def test_all_fresh_passes(tmp_path):
    result = make_probe(tmp_path).run_cycle()
    assert result.ok, result.failures


def test_reads_the_right_service_block(tmp_path):
    status = tmp_path / "status.dat"
    status.write_text(status_text(last_check=1795399970))
    assert alerting_probe.service_last_check(str(status), "prober", "alerting-canary") == 1795399970
    assert alerting_probe.service_last_check(str(status), "nas", "alerting-canary") == 1
    assert alerting_probe.service_last_check(str(status), "prober", "nope") is None


def test_reads_status_created(tmp_path):
    status = tmp_path / "status.dat"
    status.write_text(status_text(created=1795399990))
    assert alerting_probe.status_created(str(status)) == 1795399990


def test_stale_status_file_fails_and_skips_the_canary_check(tmp_path):
    # A frozen status.dat (homelabia#647: a file bind mount keeps the old inode after Nagios
    # renames a new copy over it) must say so, not report an old canary check.
    result = make_probe(tmp_path, created=NOW - 61, last_check=NOW - 999).run_cycle()
    assert result.failures == ["status: status.dat last written 61s ago (max 60s)"]


def test_status_file_at_the_limit_passes(tmp_path):
    assert make_probe(tmp_path, created=NOW - 60).run_cycle().ok


def test_status_file_without_created_fails(tmp_path):
    probe = make_probe(tmp_path)
    no_info = status_text().split("\n\n", 1)[1]
    Path(probe.config.status_file).write_text(no_info, encoding="utf-8")
    assert probe.run_cycle().failures == ["status: no created= in status.dat"]


def test_stale_status_file_still_reports_deliveries(tmp_path):
    result = make_probe(tmp_path, created=NOW - 600, slack=None).run_cycle()
    assert result.failures == [
        "status: status.dat last written 600s ago (max 60s)",
        f"slack: no delivery recorded ({tmp_path / 'sre-canary' / 'slack.last'})",
    ]


def test_stale_canary_check_fails(tmp_path):
    result = make_probe(tmp_path, last_check=NOW - 181).run_cycle()
    assert not result.ok
    assert result.failures == ["canary: last check 181s ago (max 180s)"]


def test_canary_missing_from_status_fails(tmp_path):
    probe = make_probe(tmp_path)
    probe.config.service = "not-there"
    assert "not in status.dat" in probe.run_cycle().failures[0]


def test_unreadable_status_fails(tmp_path):
    probe = make_probe(tmp_path)
    probe.config.status_file = str(tmp_path / "missing.dat")
    assert probe.run_cycle().failures[0].startswith("canary: cannot read")


def test_old_delivery_fails_and_names_the_channel(tmp_path):
    result = make_probe(tmp_path, zulip=NOW - 4501).run_cycle()
    assert len(result.failures) == 1
    assert result.failures[0].startswith("zulip: last delivery 75 min ago")


def test_delivery_at_the_limit_passes(tmp_path):
    assert make_probe(tmp_path, slack=NOW - 4500, zulip=NOW - 4500).run_cycle().ok


def test_missing_record_fails(tmp_path):
    result = make_probe(tmp_path, slack=None).run_cycle()
    assert result.failures[0].startswith("slack: no delivery recorded")


def test_every_failure_is_reported(tmp_path):
    result = make_probe(tmp_path, last_check=NOW - 999, slack=None, zulip=NOW - 9999).run_cycle()
    assert [f.split(":")[0] for f in result.failures] == ["canary", "slack", "zulip"]


def test_malformed_record_fails(tmp_path):
    probe = make_probe(tmp_path)
    (Path(probe.config.record_dir) / "slack.last").write_text("garbage\n")
    assert probe.run_cycle().failures[0].startswith("slack: no delivery recorded")


def test_render_none_before_first_cycle(tmp_path):
    assert make_probe(tmp_path).render() is None


def test_render_two_series(tmp_path):
    probe = make_probe(tmp_path)
    probe.record(probe.run_cycle())
    text = probe.render()
    assert "probe_success 1\n" in text
    series = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert [s.split()[0] for s in series] == ["probe_success", "probe_duration_seconds"]


def test_render_failure(tmp_path):
    probe = make_probe(tmp_path, slack=None)
    probe.record(probe.run_cycle())
    assert "probe_success 0\n" in probe.render()


def test_stale_result_reads_as_failing(tmp_path, monkeypatch):
    probe = make_probe(tmp_path)
    clock = [1000.0]
    monkeypatch.setattr(alerting_probe.time, "monotonic", lambda: clock[0])
    probe.record(alerting_probe.CycleResult([], 0.1))
    clock[0] += 150
    assert "probe_success 1\n" in probe.render()
    clock[0] += 1
    assert "probe_success 0\n" in probe.render()


def test_parse_args_defaults_match_the_plan():
    cfg = alerting_probe.parse_args([])
    assert (cfg.max_check_age, cfg.max_delivery_age, cfg.stale_after) == (
        180.0,
        4500.0,
        150.0,
    )
    assert (cfg.port, cfg.interval, cfg.channels) == (9470, 60.0, "slack,zulip")
    assert cfg.max_status_age == 60.0
    assert cfg.status_file == "/usr/local/nagios/var/status.dat"


def test_sigterm_stops_the_service_cleanly(tmp_path):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    cmd = [
        sys.executable,
        str(SCRIPT),
        "--port",
        str(port),
        "--status-file",
        str(tmp_path / "x"),
    ]
    proc = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True)  # pylint: disable=consider-using-with
    try:
        # The first cycle runs in its own thread and may log before "serving",
        # so read until it appears (a bounded number of lines, stopping at it).
        seen = []
        while len(seen) < 5 and not any("serving" in line for line in seen):
            seen.append(proc.stderr.readline())
        assert any("serving" in line for line in seen), seen
        proc.send_signal(signal.SIGTERM)
        out = proc.communicate(timeout=15)[1]
        assert proc.returncode == 0
        assert "stopped" in out
    finally:
        if proc.poll() is None:  # never leave the child, or the suite, hanging
            proc.kill()
            proc.wait()


def test_sender_writes_one_external_command_to_a_fifo(tmp_path):
    fifo = tmp_path / "nagios.cmd"
    os.mkfifo(fifo)
    reader = subprocess.Popen(["cat", str(fifo)], stdout=subprocess.PIPE, text=True)  # pylint: disable=consider-using-with
    try:
        sent = subprocess.run(
            ["sh", str(SENDER), str(fifo), "prober"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        line = reader.communicate(timeout=15)[0]
    finally:
        if reader.poll() is None:
            reader.kill()
            reader.wait()
    assert sent.returncode == 0, sent.stderr
    assert line.endswith("] SEND_CUSTOM_SVC_NOTIFICATION;prober;alerting-canary;0;sre-harness;hourly canary\n")
    assert line.startswith("[") and line[1:11].isdigit()


def test_sender_times_out_when_nothing_reads(tmp_path):
    fifo = tmp_path / "nagios.cmd"
    os.mkfifo(fifo)
    start = time.monotonic()
    sent = subprocess.run(
        ["sh", str(SENDER), str(fifo), "prober"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert sent.returncode == 1
    assert "within 10s" in sent.stderr
    assert time.monotonic() - start < 20


def test_sender_refuses_a_missing_pipe(tmp_path):
    sent = subprocess.run(
        ["sh", str(SENDER), str(tmp_path / "nope"), "prober"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert sent.returncode == 1
    assert "not a named pipe" in sent.stderr


def test_listen_defaults_to_localhost_and_can_be_widened():
    assert alerting_probe.parse_args([]).listen == "127.0.0.1"
    assert alerting_probe.parse_args(["--listen", "0.0.0.0"]).listen == "0.0.0.0"  # noqa: S104


def test_sender_needs_the_host(tmp_path):
    sent = subprocess.run(["sh", str(SENDER), str(tmp_path / "nope")], capture_output=True, text=True, check=False)
    assert sent.returncode == 2
    assert "usage" in sent.stderr


def test_sender_loop_mode_sends_every_interval_and_stops_on_term(tmp_path):
    fifo = tmp_path / "nagios.cmd"
    os.mkfifo(fifo)
    # A reader that keeps reopening the pipe across sends, as Nagios does.
    reader = subprocess.Popen(  # pylint: disable=consider-using-with
        ["sh", "-c", 'while :; do cat "$1"; done', "sh", str(fifo)], stdout=subprocess.DEVNULL
    )
    sender = subprocess.Popen(  # pylint: disable=consider-using-with
        ["sh", str(SENDER), "-e", "1", "-d", "0", str(fifo), "prober"], stdout=subprocess.PIPE, text=True
    )
    try:
        time.sleep(2.5)
        sender.send_signal(signal.SIGTERM)
        out, _ = sender.communicate(timeout=10)
    finally:
        for proc in (sender, reader):
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    assert sender.returncode == 0
    assert out.count("sent: ") >= 2


# --- the http status source: statusjson.cgi as a read-only login (homelabia#649) ---


def make_http_probe(tmp_path, nagios, phrase="probe-pw", slack=NOW - 600, zulip=NOW - 600):  # pylint: disable=redefined-outer-name
    probe = make_probe(tmp_path, slack=slack, zulip=zulip)
    secret = tmp_path / "nagios-probe-password"
    secret.write_text(f"{phrase}\n")
    probe.config.status_source = "http"
    probe.config.status_file = str(tmp_path / "never-read.dat")
    probe.config.nagios_url = nagios.url
    probe.config.nagios_password_file = str(secret)
    return probe


# pylint: disable=redefined-outer-name
def test_http_all_fresh_passes(tmp_path, nagios):
    result = make_http_probe(tmp_path, nagios).run_cycle()
    assert result.ok, result.failures


def test_http_stale_status_fails_and_skips_the_canary_check(tmp_path, nagios):
    nagios.updated = NOW - 61
    nagios.services[("prober", "alerting-canary")] = NOW - 999
    result = make_http_probe(tmp_path, nagios).run_cycle()
    assert result.failures == ["status: statusjson.cgi last updated 61s ago (max 60s)"]


def test_http_status_at_the_limit_passes(tmp_path, nagios):
    nagios.updated = NOW - 60
    assert make_http_probe(tmp_path, nagios).run_cycle().ok


def test_http_stale_canary_check_fails(tmp_path, nagios):
    nagios.services[("prober", "alerting-canary")] = NOW - 181
    result = make_http_probe(tmp_path, nagios).run_cycle()
    assert result.failures == ["canary: last check 181s ago (max 180s)"]


def test_http_unknown_canary_fails(tmp_path, nagios):
    probe = make_http_probe(tmp_path, nagios)
    probe.config.service = "not-there"
    assert probe.run_cycle().failures == ["canary: prober;not-there not in statusjson.cgi"]


def test_http_wrong_password_fails_loudly_without_the_password(tmp_path, nagios):
    result = make_http_probe(tmp_path, nagios, phrase="wrong-pw").run_cycle()
    assert result.failures == ["canary: cannot read statusjson.cgi: statusjson.cgi: HTTP 401 (login refused)"]


def test_http_missing_password_file_fails(tmp_path, nagios):
    probe = make_http_probe(tmp_path, nagios)
    probe.config.nagios_password_file = str(tmp_path / "missing")
    failure = probe.run_cycle().failures[0]
    assert failure.startswith("canary: cannot read statusjson.cgi: cannot read the password file")


def test_http_source_still_checks_deliveries(tmp_path, nagios):
    result = make_http_probe(tmp_path, nagios, zulip=NOW - 4501).run_cycle()
    assert [f.split(":")[0] for f in result.failures] == ["zulip"]


def test_http_source_reads_the_password_file_each_cycle(tmp_path, nagios):
    probe = make_http_probe(tmp_path, nagios, phrase="old-pw")
    assert not probe.run_cycle().ok
    Path(probe.config.nagios_password_file).write_text("probe-pw\n")
    assert probe.run_cycle().ok


def test_parse_args_defaults_to_the_file_source():
    assert alerting_probe.parse_args([]).status_source == "file"


def test_parse_args_accepts_an_https_nagios_url():
    cfg = alerting_probe.parse_args(["--status-source=http", "--nagios-url=https://nagios.example/nagios/cgi-bin/"])
    assert (cfg.status_source, cfg.nagios_user) == ("http", "sre-probe")
    assert cfg.nagios_password_file == "/run/secrets/nagios-probe-password"


def test_parse_args_accepts_plain_http_only_to_a_listed_host():
    url = "--nagios-url=http://nagios.example:8080/nagios/cgi-bin/"
    with pytest.raises(SystemExit):
        alerting_probe.parse_args(["--status-source=http", url])
    cfg = alerting_probe.parse_args(["--status-source=http", url, "--allow-http-host=nagios.example"])
    assert cfg.allow_http_host == "nagios.example"


@pytest.mark.parametrize(
    "argv",
    [
        ["--status-source=http"],
        ["--status-source=http", "--nagios-url=https://u:p@nagios.example/"],  # identifier-allow
        ["--status-source=livestatus"],
    ],
)
def test_parse_args_refuses_an_unusable_source(argv):
    with pytest.raises(SystemExit):
        alerting_probe.parse_args(argv)
