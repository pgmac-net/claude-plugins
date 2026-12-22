"""Tests for probes/alerting_probe.py (ansible#385, homelabia#649).

The probe reads Nagios' status from statusjson.cgi; the `nagios` fixture (conftest.py) is a fake
Nagios CGI server. Run: uv run --with pytest pytest tests/probes/test_alerting_probe.py
"""

# pylint: disable=missing-function-docstring,redefined-outer-name,duplicate-code
import importlib.util
import signal
import socket
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "probes" / "alerting_probe.py"
# alerting_probe imports nagios_cgi from its own directory, as it does in the image.
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("alerting_probe", SCRIPT)
alerting_probe = importlib.util.module_from_spec(SPEC)
sys.modules["alerting_probe"] = alerting_probe
SPEC.loader.exec_module(alerting_probe)  # type: ignore[union-attr]

NOW = 1795400000
HTTPS_URL = "--nagios-url=https://nagios.example/nagios/cgi-bin/"


def make_probe(tmp_path, nagios, phrase="probe-pw", slack=NOW - 600, zulip=NOW - 600):
    records = tmp_path / "sre-canary"
    records.mkdir()
    for name, epoch in (("slack", slack), ("zulip", zulip)):
        if epoch is not None:
            (records / f"{name}.last").write_text(f"{epoch}\n")
    secret = tmp_path / "nagios-probe-password"
    secret.write_text(f"{phrase}\n")
    cfg = alerting_probe.Config(
        record_dir=str(records),
        nagios_url=nagios.url,
        nagios_password_file=str(secret),
    )
    return alerting_probe.AlertingProbe(cfg, clock=lambda: NOW)


def test_old_delivery_fails_and_names_the_channel(tmp_path, nagios):
    result = make_probe(tmp_path, nagios, zulip=NOW - 4501).run_cycle()
    assert len(result.failures) == 1
    assert result.failures[0].startswith("zulip: last delivery 75 min ago")


def test_delivery_at_the_limit_passes(tmp_path, nagios):
    assert make_probe(tmp_path, nagios, slack=NOW - 4500, zulip=NOW - 4500).run_cycle().ok


def test_missing_record_fails(tmp_path, nagios):
    result = make_probe(tmp_path, nagios, slack=None).run_cycle()
    assert result.failures[0].startswith("slack: no delivery recorded")


def test_every_failure_is_reported(tmp_path, nagios):
    nagios.services[("prober", "alerting-canary")] = NOW - 999
    result = make_probe(tmp_path, nagios, slack=None, zulip=NOW - 9999).run_cycle()
    assert [f.split(":")[0] for f in result.failures] == ["canary", "slack", "zulip"]


def test_malformed_record_fails(tmp_path, nagios):
    probe = make_probe(tmp_path, nagios)
    (Path(probe.config.record_dir) / "slack.last").write_text("garbage\n")
    assert probe.run_cycle().failures[0].startswith("slack: no delivery recorded")


def test_render_none_before_first_cycle(tmp_path, nagios):
    assert make_probe(tmp_path, nagios).render() is None


def test_render_two_series(tmp_path, nagios):
    probe = make_probe(tmp_path, nagios)
    probe.record(probe.run_cycle())
    text = probe.render()
    assert "probe_success 1\n" in text
    series = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert [s.split()[0] for s in series] == ["probe_success", "probe_duration_seconds"]


def test_render_failure(tmp_path, nagios):
    probe = make_probe(tmp_path, nagios, slack=None)
    probe.record(probe.run_cycle())
    assert "probe_success 0\n" in probe.render()


def test_stale_result_reads_as_failing(tmp_path, nagios, monkeypatch):
    probe = make_probe(tmp_path, nagios)
    clock = [1000.0]
    monkeypatch.setattr(alerting_probe.time, "monotonic", lambda: clock[0])
    probe.record(alerting_probe.CycleResult([], 0.1))
    clock[0] += 150
    assert "probe_success 1\n" in probe.render()
    clock[0] += 1
    assert "probe_success 0\n" in probe.render()


def test_parse_args_defaults_match_the_plan():
    cfg = alerting_probe.parse_args([HTTPS_URL])
    assert (cfg.max_check_age, cfg.max_delivery_age, cfg.stale_after) == (
        180.0,
        4500.0,
        150.0,
    )
    assert (cfg.port, cfg.interval, cfg.channels) == (9470, 60.0, "slack,zulip")
    assert cfg.max_status_age == 60.0
    assert (cfg.nagios_user, cfg.nagios_password_file) == ("sre-probe", "/run/secrets/nagios-probe-password")


def test_sigterm_stops_the_service_cleanly():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    # Nothing answers at this loopback URL, so the first cycle fails fast; the service still runs.
    cmd = [sys.executable, str(SCRIPT), "--port", str(port), "--nagios-url", "http://127.0.0.1:9/nagios/cgi-bin/"]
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


def test_listen_defaults_to_localhost_and_can_be_widened():
    assert alerting_probe.parse_args([HTTPS_URL]).listen == "127.0.0.1"
    assert alerting_probe.parse_args([HTTPS_URL, "--listen", "0.0.0.0"]).listen == "0.0.0.0"  # noqa: S104


# --- statusjson.cgi as a read-only login (homelabia#649) ---


def test_all_fresh_passes(tmp_path, nagios):
    result = make_probe(tmp_path, nagios).run_cycle()
    assert result.ok, result.failures


def test_stale_status_fails_and_skips_the_canary_check(tmp_path, nagios):
    nagios.updated = NOW - 61
    nagios.services[("prober", "alerting-canary")] = NOW - 999
    result = make_probe(tmp_path, nagios).run_cycle()
    assert result.failures == ["status: statusjson.cgi last updated 61s ago (max 60s)"]


def test_status_at_the_limit_passes(tmp_path, nagios):
    nagios.updated = NOW - 60
    assert make_probe(tmp_path, nagios).run_cycle().ok


def test_stale_canary_check_fails(tmp_path, nagios):
    nagios.services[("prober", "alerting-canary")] = NOW - 181
    result = make_probe(tmp_path, nagios).run_cycle()
    assert result.failures == ["canary: last check 181s ago (max 180s)"]


def test_unknown_canary_fails(tmp_path, nagios):
    probe = make_probe(tmp_path, nagios)
    probe.config.service = "not-there"
    assert probe.run_cycle().failures == ["canary: prober;not-there not in statusjson.cgi"]


def test_wrong_password_fails_loudly_without_the_password(tmp_path, nagios):
    result = make_probe(tmp_path, nagios, phrase="wrong-pw").run_cycle()
    assert result.failures == ["canary: cannot read statusjson.cgi: statusjson.cgi: HTTP 401 (login refused)"]


def test_missing_password_file_fails(tmp_path, nagios):
    probe = make_probe(tmp_path, nagios)
    probe.config.nagios_password_file = str(tmp_path / "missing")
    failure = probe.run_cycle().failures[0]
    assert failure.startswith("canary: cannot read statusjson.cgi: cannot read the password file")


def test_source_still_checks_deliveries(tmp_path, nagios):
    result = make_probe(tmp_path, nagios, zulip=NOW - 4501).run_cycle()
    assert [f.split(":")[0] for f in result.failures] == ["zulip"]


def test_source_reads_the_password_file_each_cycle(tmp_path, nagios):
    probe = make_probe(tmp_path, nagios, phrase="old-pw")
    assert not probe.run_cycle().ok
    Path(probe.config.nagios_password_file).write_text("probe-pw\n")
    assert probe.run_cycle().ok


def test_parse_args_accepts_an_https_nagios_url():
    cfg = alerting_probe.parse_args([HTTPS_URL])
    assert cfg.nagios_url == "https://nagios.example/nagios/cgi-bin/"


def test_parse_args_accepts_plain_http_only_to_a_listed_host():
    url = "--nagios-url=http://nagios.example:8080/nagios/cgi-bin/"
    with pytest.raises(SystemExit):
        alerting_probe.parse_args([url])
    cfg = alerting_probe.parse_args([url, "--allow-http-host=nagios.example"])
    assert cfg.allow_http_host == "nagios.example"


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--nagios-url=https://u:p@nagios.example/"],  # identifier-allow
        [HTTPS_URL, "--status-source=file"],
        [HTTPS_URL, "--status-file=/usr/local/nagios/var/status.dat"],
    ],
)
def test_parse_args_refuses_an_unusable_nagios_setting(argv):
    with pytest.raises(SystemExit):
        alerting_probe.parse_args(argv)
