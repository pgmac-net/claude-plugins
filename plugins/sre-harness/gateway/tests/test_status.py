"""What a status says, from plain facts: no chat, no agent, no network."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from sre_gateway import harness, status
from sre_gateway.status import AgentLine, Alerts, Facts, Health, Incidents, Security, render

NOW = datetime(2026, 12, 1, 11, 0, tzinfo=UTC)
ZONE = "Australia/Brisbane"
Alert = harness.alerts.Alert
Overview = harness.alerts.Overview
Record = harness.incident_summary.Record
Summary = harness.incident_summary.Summary


def alert(check="HTTP", state="CRITICAL", minutes=10, output="refused"):
    return Alert("web01", check, state, output, int((NOW - timedelta(minutes=minutes)).timestamp()))


def record(number=7, kind="incident", state="active", **extra):
    values = {
        "id": f"tracker-{number}",
        "kind": kind,
        "state": state,
        "title": "Web down",
        "url": f"https://github.com/example-org/incidents/issues/{number}",
        "phase": "Resolved" if state != "active" else "Diagnosing",
        "severity": "P2",
        "started": NOW - timedelta(hours=2, minutes=5),
        **extra,
    }
    return Record(**values)


def agent(**extra):
    values = {"id": "tracker-7", "what": "incident", "state": "working", "seconds": 720, **extra}
    return AgentLine(**values)


def facts(**extra):
    values = {
        "now": NOW,
        "timezone": ZONE,
        "max_sessions": 2,
        "live": 0,
        "waiting": 0,
        "agents": [],
        "alerts": Alerts(Overview([]), {}),
        "incidents": Incidents(Summary()),
        "security": None,
        "question_block": None,
        "health": Health(version="1.2.3", uptime=3700),
        **extra,
    }
    return Facts(**values)


def test_a_quiet_site_says_so_in_one_headline():
    text = render(facts())
    assert text.splitlines()[0] == "**0 unhandled alerts · 0 active incidents · 0 of 2 agents in use**"
    assert "No unhandled alerts." in text and "No open incidents." in text


# --- alerts ----------------------------------------------------------------------------


def test_alerts_are_counted_by_state_and_listed_oldest_first_without_their_output():
    found = Overview([alert("Disk", "WARNING", 120), alert("HTTP", "CRITICAL", 10)], acknowledged=2, downtime=1)
    text = render(facts(alerts=Alerts(found, {"triaged": 1, "unclaimed": 1})))
    assert "2 unhandled (1 CRITICAL, 1 WARNING)" in text
    assert text.index("`web01/Disk` WARNING, 2h 0m") < text.index("`web01/HTTP` CRITICAL, 10m 0s")
    assert "refused" not in text
    assert "Handled: 2 acknowledged, 1 in downtime" in text
    assert "Triage: 1 already triaged, 1 not on a triaged service" in text


def test_handled_problems_show_even_when_nothing_is_unhandled():
    text = render(facts(alerts=Alerts(Overview([], acknowledged=3, muted=1), {})))
    assert "No unhandled alerts." in text
    assert "Handled: 3 acknowledged, 1 with notifications off" in text


def test_only_the_oldest_alerts_are_listed():
    text = render(facts(alerts=Alerts(Overview([alert(f"c{n}") for n in range(13)]), {})))
    assert text.count("`web01/") == 10 and "+3 more" in text


def test_a_check_name_cannot_leave_its_code_span():
    text = render(facts(alerts=Alerts(Overview([alert("a`b\nc")]), {})))
    assert "`web01/a'b c`" in text


def test_an_unreadable_alert_source_says_when_it_was_last_read():
    last = (NOW - timedelta(minutes=4)).timestamp()
    text = render(facts(alerts=Alerts(None, {}, error="TimeoutError", last_read=last)))
    assert "could not be read (TimeoutError); last read at 20:56 AEST" in text
    assert text.splitlines()[0].startswith("**alerts unknown ·")


def test_a_site_with_no_alert_source_says_so():
    assert "No alert source is configured." in render(facts(alerts=None))


# --- incidents ---------------------------------------------------------------------------


def test_an_active_incident_shows_its_phase_start_and_run_time():
    text = render(facts(incidents=Incidents(Summary([record()]))))
    assert "1 active incident ·" in text.splitlines()[0]
    assert (
        "[tracker-7](https://github.com/example-org/incidents/issues/7) P2 Diagnosing: Web down"
        " (started 2026-12-01 18:55 AEST, running 2h 5m)" in text
    )


def test_one_awaiting_close_shows_how_long_it_ran():
    done = record(8, state="awaiting", resolved=NOW - timedelta(hours=1))
    text = render(facts(incidents=Incidents(Summary([done, record(9, state="awaiting")]))))
    assert "Awaiting close: 2" in text
    assert "started 2026-12-01 18:55 AEST, ran 1h 5m)" in text
    assert "started 2026-12-01 18:55 AEST, run time not recorded)" in text
    assert "0 active incidents" in text.splitlines()[0]


def test_kinds_are_apart_and_empty_ones_left_out():
    records = [record(1, "triage"), record(2, "security"), record(3, "drill")]
    text = render(facts(incidents=Incidents(Summary(records))))
    for heading in ("Unattended triage", "Security incident", "Drill"):
        assert f"**{heading}**" in text
    assert "**Incident**" not in text
    # A drill is not a live incident.
    assert "0 active incidents · 1 active triage · 1 active security incident ·" in text.splitlines()[0]


def test_phases_are_counted_for_active_ones():
    records = [record(1), record(2), record(3, phase="Mitigating")]
    assert "Active: 3 (2 Diagnosing, 1 Mitigating)" in render(facts(incidents=Incidents(Summary(records))))


def test_closed_ones_are_counted_only_and_a_triage_says_how_many_were_dismissed():
    records = [record(1, "triage", "closed", dismissed=True), record(2, "triage", "closed"), record(3, state="closed")]
    text = render(facts(incidents=Incidents(Summary(records))))
    assert "Closed in 7 days: 2 (1 dismissed, 1 other)" in text
    assert "Closed in 7 days: 1" in text
    assert "tracker-3" not in text


def test_a_long_list_is_cut_and_says_so():
    text = render(facts(incidents=Incidents(Summary([record(n) for n in range(20)], truncated=True))))
    assert text.count("started 2026") == 15 and "+5 more" in text
    assert "there may be more" in text


def test_an_unreadable_tracker_falls_back_to_the_gateways_conversations():
    text = render(facts(incidents=Incidents(None, error="SiteError", known=["tracker-7 Web down", "no record yet"])))
    assert "could not be read (SiteError)" in text
    assert "- tracker-7 Web down" in text and "- no record yet" in text
    assert "incidents unknown" in text.splitlines()[0]


def test_a_title_cannot_make_a_link_or_code():
    text = render(facts(incidents=Incidents(Summary([record(title="[x](https://evil.example) `a` **b**")]))))
    assert "](https://evil" not in text and "`a`" not in text and "**b**" not in text


# --- agents -------------------------------------------------------------------------------


def test_agents_show_use_waiting_and_each_ones_work():
    text = render(facts(live=2, waiting=1, agents=[agent(), agent(id="a2", what="question", state="idle", seconds=30)]))
    assert "2 of 2 in use, 0 free, 1 waiting for one" in text
    assert "`tracker-7` incident: working for 12m 0s" in text
    assert "`a2` question: idle for 30s" in text


def test_whether_a_question_or_a_security_triage_could_start():
    ready = render(facts(security=Security(enabled=True, cap=10)))
    assert "A question could start now." in ready and "A security triage could start now." in ready
    blocked = render(
        facts(question_block="no agent session would be left free", security=Security(True, 10, block="x"))
    )
    assert "A question cannot start: no agent session would be left free." in blocked
    assert "A security triage cannot start: x." in blocked


@pytest.mark.parametrize(
    ("line", "hint"),
    [
        (agent(state="approval"), "answer the approval request for `tracker-7`"),
        (agent(), "`tracker-7` frees its agent when its turn ends"),
        (agent(state="idle", parks_at=NOW + timedelta(minutes=10)), "stops at 21:10 AEST if nobody writes"),
        (agent(state="idle", releasable=True), "`/sre release tracker-7`"),
        (agent(state="idle", reclaimable=True), "stopped automatically when incident work needs it"),
    ],
)
def test_hints_on_freeing_an_agent_come_when_agents_are_short(line, hint):
    short = facts(live=2, agents=[line], question_block="busy")
    assert hint in render(short)
    assert "To free an agent" not in render(facts(live=1, agents=[line]))


def test_a_quiet_security_batch_is_listed_and_not_releasable():
    text = render(
        facts(live=2, agents=[agent(id="", what="security triage of host-a", seconds=None)], question_block="busy")
    )
    assert "- security triage of host-a: working" in text
    assert "/sre release" not in text


# --- security triage and health -------------------------------------------------------------


def test_security_triage_shows_its_cap_and_what_was_given_up():
    section = Security(True, 10, used=3, running=["host-a"], gave_up=["example-org/x#4"])
    text = render(facts(security=section))
    assert "Enabled; 3 of 10 sessions used today" in text
    assert "Running: host-a" in text
    assert "Given up on: example-org/x#4" in text
    assert "Held back" not in text
    assert "Paused until" not in text
    assert "Paused until 12:30, after an error before it read its issues" in render(
        facts(security=Security(True, 10, paused="12:30"))
    )
    held = render(facts(security=Security(True, 10, held="an outage is being worked: catalog-1 (for 6h 0m)")))
    assert "Held back: an outage is being worked: catalog-1 (for 6h 0m)" in held
    assert "Disabled" in render(facts(security=Security(False, 10)))
    assert "Security triage" not in render(facts())


def test_health_shows_version_uptime_and_the_agents_last_turn_and_error():
    health = Health(
        "1.2.3",
        3700,
        sources={"Alert source": "readable"},
        last_ok=NOW.timestamp() - 60,
        last_error=(NOW.timestamp(), "limit"),
    )
    text = render(facts(health=health))
    assert "Gateway 1.2.3, up 1h 1m" in text
    assert "Alert source: readable" in text
    assert "Last agent turn that finished: 2026-12-01 20:59 AEST" in text
    assert "Last agent error: 2026-12-01 21:00 AEST, limit" in text


def test_health_says_none_since_restart():
    text = render(facts())
    assert "Last agent turn that finished: none since restart" in text
    assert "Last agent error: none since restart" in text


def test_a_long_run_time_is_in_days():
    assert status.duration(3 * 86400 + 4 * 3600 + 59) == "3d 4h"
    assert status.duration(-5) == "0s"


def test_text_after_a_list_is_not_folded_into_its_last_item():
    lines = render(facts(alerts=Alerts(Overview([alert()], acknowledged=1), {}))).split("\n")
    handled = next(i for i, line in enumerate(lines) if line.startswith("Handled"))
    assert lines[handled - 1] == "" and lines[handled - 2].startswith("- ")
