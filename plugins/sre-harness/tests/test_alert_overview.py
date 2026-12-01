"""The alerts a status shows: handled problems counted apart, and why each unhandled one is not being triaged."""

from __future__ import annotations

import alerts

NOW = 1_800_000_000


def problem(status=16, **extra):
    return {"status": status, "state_type": 1, "plugin_output": "x", "last_state_change": NOW * 1000, **extra}


def test_the_overview_counts_handled_problems_apart_from_unhandled_ones():
    services = {
        "servicelist": {
            "web01": {
                "open": problem(),
                "acked": problem(problem_has_been_acknowledged=True),
                "both": problem(problem_has_been_acknowledged=True, scheduled_downtime_depth=1),
                "down": problem(scheduled_downtime_depth=1),
                "quiet": problem(notifications_enabled=False),
                "soft": problem(state_type=0),
            }
        }
    }
    found = alerts.overview({}, services)
    assert [alert.check for alert in found.unhandled] == ["open"]
    assert (found.acknowledged, found.downtime, found.muted) == (2, 1, 1)


def test_the_overview_counts_handled_host_problems_and_skips_checks_on_a_down_host():
    hosts = {"hostlist": {"web01": problem(4), "web02": problem(8, problem_has_been_acknowledged=True)}}
    services = {"servicelist": {"web01": {"HTTP": problem(), "acked": problem(problem_has_been_acknowledged=True)}}}
    found = alerts.overview(hosts, services)
    assert [(alert.host, alert.check) for alert in found.unhandled] == [("web01", None)]
    assert found.acknowledged == 1


def test_a_check_that_is_ok_is_never_counted():
    found = alerts.overview({}, {"servicelist": {"web01": {"HTTP": problem(2, problem_has_been_acknowledged=True)}}})
    assert found == alerts.Overview([])


def test_why_each_unhandled_problem_is_not_being_triaged_is_counted():
    def one(check, host="web01", since=NOW - 600):
        return alerts.Alert(host, check, "CRITICAL", "x", since)

    problems = [one("seen"), one("cold"), one("new", since=NOW), one("toy", host="lab01"), one("go", host="web02")]
    index = {"web01": [("component:shop", 1)], "lab01": [("component:toy", 3)], "web02": [("component:api", 1)]}
    counts = alerts.triage_counts(
        problems,
        index,
        {**alerts.DEFAULTS, "tiers": [1]},
        seen={problems[0].key},
        cooldowns={"component:shop": NOW - 60},
        now=NOW,
    )
    assert counts == {"triaged": 1, "cooling": 1, "recent": 1, "unclaimed": 1, "next": 1}


def test_a_problem_already_triaged_is_counted_as_that_whoever_claims_it():
    seen = alerts.Alert("lab01", "x", "CRITICAL", "x", NOW - 600)
    counts = alerts.triage_counts([seen], {}, alerts.DEFAULTS, seen={seen.key}, cooldowns={}, now=NOW)
    assert counts["triaged"] == 1 and sum(counts.values()) == 1


def test_a_retry_that_is_due_counts_as_next_not_triaged_or_cooling():
    waiting = alerts.Alert("web01", "HTTP", "CRITICAL", "x", NOW - 600)
    index = {"web01": [("component:shop", 1)]}
    counts = alerts.triage_counts(
        [waiting],
        index,
        {**alerts.DEFAULTS, "tiers": [1]},
        seen=set(),
        cooldowns={"component:shop": NOW - 60},
        now=NOW,
        due=frozenset({waiting.key}),
    )
    assert counts == {"triaged": 0, "cooling": 0, "recent": 0, "unclaimed": 0, "next": 1}
