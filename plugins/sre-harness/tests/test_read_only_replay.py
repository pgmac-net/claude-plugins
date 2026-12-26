"""Replay of every shell command that stopped at an approval request in one site's past incidents (homelabia#656).

fixtures/historic_asks.json holds them scrubbed of the site's names: deduplicated, quoted text blanked where the
judge refused the command anyway, and kept only where scrubbing did not change the verdict. `auto_approved` is
the verdict the judge gave the real command in the real site; `mutates` is what audit.is_mutation said, with
its one false positive (a grep whose pattern held "rm ") corrected by hand. Every auto-approved entry was
read by hand before this was recorded. Three globs that passed then ask since homelabia#723,
and five harness reads, piped or joined by ';', pass. Those were read by hand too,
as was the one gh read that passes since homelabia#734.
"""

from __future__ import annotations

import json
from pathlib import Path

import chat_policy
import pytest
import read_only
import tool_policy

ASKS = json.loads((Path(__file__).parent / "fixtures" / "historic_asks.json").read_text(encoding="utf-8"))


@pytest.fixture(name="judged")
def fixture_judged(tmp_path, monkeypatch):
    # Where the scripts were when the commands were asked about.
    monkeypatch.setattr(chat_policy, "SCRIPTS", Path("/opt/sre-harness/plugin/scripts"))
    (tmp_path / "site").mkdir()
    policy = tool_policy.Policy.from_rules(chat_policy.rules({}), home=tmp_path)
    return [(ask, read_only.judge(ask["command"], policy, tmp_path / "site")) for ask in ASKS]


def test_no_mutation_runs_without_asking(judged):
    assert [ask["command"] for ask, verdict in judged if ask["mutates"] and verdict.read_only] == []


def test_every_verdict_is_the_recorded_one(judged):
    changed = [
        (ask["command"][:120], verdict.reason) for ask, verdict in judged if verdict.read_only != ask["auto_approved"]
    ]
    assert changed == []


def test_every_request_over_ssh_still_asks(judged):
    """ADR 0042. Quoted remote commands are blanked in the fixture; test_read_only.py covers their shapes."""
    over_ssh = [(ask["command"], verdict) for ask, verdict in judged if ask["command"].startswith("ssh ")]
    assert len(over_ssh) == 13
    assert [command for command, verdict in over_ssh if verdict.read_only] == []


def test_about_a_quarter_of_the_asks_no_longer_stop(judged):
    passed = sum(verdict.read_only for _ask, verdict in judged)
    assert len(judged) > 250 and passed >= 75
