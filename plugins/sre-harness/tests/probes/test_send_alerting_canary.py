"""Tests for probes/send_alerting_canary.py, the cmd.cgi canary sender (homelabia#649).

Run: uv run --with pytest pytest tests/probes/test_send_alerting_canary.py
"""

# pylint: disable=missing-function-docstring,redefined-outer-name
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

SENDER = Path(__file__).resolve().parents[2] / "probes" / "send_alerting_canary.py"


@pytest.fixture
def secret(tmp_path):
    path = tmp_path / "nagios-canary-password"
    path.write_text("canary-pw\n")
    return path


def sender_args(nagios, secret, *extra, host="prober"):
    return [sys.executable, str(SENDER), f"--nagios-url={nagios.url}", f"--password-file={secret}", *extra, host]


def run(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)


def test_sends_the_canary_once(nagios, secret):
    sent = run(sender_args(nagios, secret))
    assert sent.returncode == 0, sent.stdout + sent.stderr
    assert "sent: SEND_CUSTOM_SVC_NOTIFICATION;prober;alerting-canary as canary" in sent.stdout
    assert len(nagios.commands) == 1
    command = nagios.commands[0]
    assert (command["user"], command["cmd_typ"], command["host"], command["service"]) == (
        "canary",
        "160",
        "prober",
        "alerting-canary",
    )
    assert command["com_data"] == "hourly canary"


def test_a_refused_command_fails_and_says_why(nagios, secret):
    sent = run(sender_args(nagios, secret, host="other-host"))
    assert sent.returncode == 1
    assert "cmd.cgi refused the command: Sorry, but you are not authorized" in sent.stdout


def test_a_wrong_password_fails_without_printing_it(nagios, tmp_path):
    secret = tmp_path / "pw"
    secret.write_text("wrong-pw\n")
    sent = run(sender_args(nagios, secret))
    assert sent.returncode == 1
    assert "cmd.cgi: HTTP 401 (login refused)" in sent.stdout
    assert "wrong-pw" not in sent.stdout + sent.stderr
    assert not nagios.commands


def test_plain_http_off_host_is_a_usage_error(tmp_path):
    args = [
        sys.executable,
        str(SENDER),
        "--nagios-url=http://nagios.example/cgi-bin/",
        f"--password-file={tmp_path}/x",
        "prober",
    ]
    sent = run(args)
    assert sent.returncode == 2
    assert "refusing to send a Nagios login over plain http" in sent.stderr


def test_plain_http_to_a_listed_host_passes_the_url_check(tmp_path):
    # The host does not resolve, so the send fails, but not on the URL guard.
    args = [
        sys.executable,
        str(SENDER),
        "--nagios-url=http://nagios.invalid/cgi-bin/",
        "--allow-http-host=nagios.invalid",
        f"--password-file={tmp_path}/x",
        "prober",
    ]
    sent = run(args)
    assert sent.returncode == 1
    assert "cannot read the password file" in sent.stdout


def test_the_host_is_required(nagios, secret):
    sent = run([sys.executable, str(SENDER), f"--nagios-url={nagios.url}", f"--password-file={secret}"])
    assert sent.returncode == 2
    assert "usage" in sent.stderr


def test_loop_mode_sends_every_interval_and_stops_on_term(nagios, secret):
    proc = subprocess.Popen(  # pylint: disable=consider-using-with
        sender_args(nagios, secret, "-e", "1", "-d", "0"), stdout=subprocess.PIPE, text=True
    )
    try:
        time.sleep(2.5)
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert proc.returncode == 0
    assert out.count("sent: ") >= 2
    assert len(nagios.commands) >= 2


def test_loop_mode_keeps_going_after_a_failed_send(nagios, tmp_path):
    secret = tmp_path / "pw"
    secret.write_text("wrong-pw\n")
    proc = subprocess.Popen(  # pylint: disable=consider-using-with
        sender_args(nagios, secret, "-e", "1", "-d", "0"), stdout=subprocess.PIPE, text=True
    )
    try:
        time.sleep(1.5)
        secret.write_text("canary-pw\n")  # rotated: the next send reads the file again
        time.sleep(1.5)
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert proc.returncode == 0
    assert "ERROR: canary not sent" in out
    assert "sent: " in out
