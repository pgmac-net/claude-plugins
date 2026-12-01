"""The incidents a status shows: which issues are incident records, their state, and how long they have run."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import incident
import incident_summary
import pytest
import sre_common

NOW = datetime(2026, 12, 1, 11, 0, tzinfo=UTC)
DOC = {
    "repos": {
        "tracker": {"repo": "example-org/incidents", "visibility": "public"},
        "catalog": {"repo": "example-org/site", "visibility": "private"},
    },
    "tracker": {"repo": "tracker", "incident_label": "incident"},
    "runner": {"tracker_repo": "catalog"},
    "incident": {"timezone": "Australia/Brisbane", "drill": {"repo": "catalog", "label": "drill"}},
}
BODY = (
    incident.MARKER + "\n## Incident\n\n**Detected:** 20:00 AEST (2026-12-01T10:00:00Z)\n"
    "**Severity:** P2 (provisional)\n**Phase:** Diagnosing\n"
)


def issue(number=1, labels=("incident",), body=BODY, state="OPEN", **extra):
    return {
        "number": number,
        "title": "Web down",
        "url": f"https://github.com/example-org/incidents/issues/{number}",
        "state": state,
        "body": body,
        "labels": [{"name": name} for name in labels],
        "createdAt": "2026-12-01T09:30:00Z",
        "closedAt": "2026-12-01T10:30:00Z" if state == "CLOSED" else None,
        **extra,
    }


def parse(**kwargs):
    return incident_summary.parse(issue(**kwargs), "tracker", DOC, NOW)


def test_an_open_record_is_active_with_its_phase_severity_and_start():
    record = parse()
    assert (record.id, record.kind, record.state) == ("tracker-1", "incident", "active")
    assert (record.phase, record.severity) == ("Diagnosing", "P2")
    assert record.started == datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    assert record.run_seconds(NOW) == 3600


def test_an_action_item_with_the_incident_label_is_not_a_record():
    assert parse(body="Fix the thing that broke.") is None


def test_a_record_shaped_body_without_a_harness_label_is_not_a_record():
    assert parse(labels=("question",)) is None


def test_a_hand_made_record_without_the_marker_counts():
    record = parse(body="**Detected:** 2026-12-01 19:00 AEST (user report)\n**Phase:** Mitigating\n")
    assert record.state == "active" and record.severity is None
    assert record.started == datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def test_a_resolved_open_record_awaits_close_and_runs_until_it_was_resolved():
    body = BODY.replace("Diagnosing", "Resolved") + "**Resolved:** 20:45 AEST (2026-12-01T10:45:00Z)\n"
    record = parse(body=body)
    assert record.state == "awaiting"
    assert record.run_seconds(NOW) == 45 * 60


def test_a_resolved_record_with_no_recorded_time_has_no_run_time():
    record = parse(body=BODY.replace("Diagnosing", "Resolved (20:39 AEST, by hand)"))
    assert record.state == "awaiting" and record.run_seconds(NOW) is None


@pytest.mark.parametrize("bad", ["(2026-99-99T10:00:00Z)", "(2020-01-01T00:00:00Z)"])
def test_an_impossible_resolved_time_is_not_recorded_rather_than_an_error(bad):
    record = parse(body=BODY.replace("Diagnosing", "Resolved") + f"**Resolved:** 20:45 AEST {bad}\n")
    assert record.state == "awaiting" and record.run_seconds(NOW) is None


@pytest.mark.parametrize("detected", ["yesterday", "2026-99-99 10:00 AEST", "(2030-01-01T00:00:00Z)"])
def test_an_unreadable_or_future_detected_time_falls_back_to_when_the_issue_was_made(detected):
    record = parse(body=f"**Detected:** {detected}\n**Phase:** Diagnosing\n")
    assert record.started == datetime(2026, 12, 1, 9, 30, tzinfo=UTC)


def test_a_closed_record_is_closed_whatever_its_phase_says():
    assert parse(state="CLOSED").state == "closed"


@pytest.mark.parametrize(
    ("labels", "kind"),
    [
        (("auto-triage",), "triage"),
        (("security-incident",), "security"),
        (("drill",), "drill"),
        (("auto-triage", "drill"), "drill"),
    ],
)
def test_the_kind_comes_from_the_labels(labels, kind):
    assert parse(labels=labels).kind == kind


def test_a_dismissed_triage_says_so():
    assert parse(labels=("auto-triage", "not-an-incident"), state="CLOSED").dismissed


def test_a_title_is_one_short_line():
    wanted = ("a b " + "x" * 300)[: incident_summary.TITLE_LIMIT - 1] + "…"
    assert parse(title="a\nb\t" + "x" * 300).title == wanted


def test_fetch_reads_each_repository_once_for_open_and_once_for_recently_closed(monkeypatch):
    calls = []

    def gh(args, stdin=None, timeout=None):  # pylint: disable=unused-argument
        calls.append((args, timeout))
        if "open" in args:
            return json.dumps([issue(1)])
        return json.dumps([issue(2, state="CLOSED"), issue(3, state="CLOSED", closedAt="2026-11-01T00:00:00Z")])

    monkeypatch.setattr(sre_common, "run_gh", gh)
    found = incident_summary.fetch(DOC, NOW, timeout=9)
    repos = sorted(args[args.index("--repo") + 1] for args, _t in calls)
    assert repos == ["example-org/incidents"] * 2 + ["example-org/site"] * 2
    assert {timeout for _a, timeout in calls} == {9}
    assert sorted(record.id for record in found.records) == ["catalog-1", "catalog-2", "tracker-1", "tracker-2"]
    assert not found.truncated


def test_fetch_says_when_a_list_was_cut_short(monkeypatch):
    rows = [issue(n, state="CLOSED") for n in range(incident_summary.LIST_LIMIT)]
    monkeypatch.setattr(sre_common, "run_gh", lambda *_a, **_k: json.dumps(rows))
    assert incident_summary.fetch(DOC, NOW).truncated


def test_a_site_without_a_runner_or_drills_reads_only_its_tracker(monkeypatch):
    doc = {**DOC, "runner": None, "incident": {"timezone": "UTC"}}
    seen = set()
    monkeypatch.setattr(sre_common, "run_gh", lambda args, **_k: seen.add(args[args.index("--repo") + 1]) or "[]")
    assert incident_summary.fetch(doc, NOW).records == [] and seen == {"example-org/incidents"}
