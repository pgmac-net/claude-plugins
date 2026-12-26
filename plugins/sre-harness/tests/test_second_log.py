"""One incident worked from two machines: each has its own audit log (homelabia#732, ADR 0045)."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import audit
import audit_hook
import committed_logs
import incident
import log_pins
import pytest
import sre_common
import state_gc
import timeline

INCIDENT = "incidents-7"
PLAIN = f"audit/{INCIDENT}.jsonl"


def git(cwd: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True)
    return done.stdout


class Code:
    """The code host: one resolved issue, its comments, and the pull requests asked for."""

    def __init__(self):
        self.comments: list[dict] = []
        self.pulls: list[dict] = []

    def __call__(self, args, stdin=None, timeout=None):  # noqa: ARG002  pylint: disable=unused-argument
        if args[0] == "api":
            return "\n".join(json.dumps(comment) for comment in self.comments)
        if args[:2] == ["issue", "comment"]:
            now = sre_common.iso_utc(sre_common.utc_now())
            self.comments.append({"body": stdin, "created_at": now, "author": "agent", "association": "OWNER"})
            return "https://example.com/c/1\n"
        if args[:2] == ["issue", "view"] and "--jq" in args:
            return "CLOSED\n"
        if args[:2] == ["issue", "view"]:
            return json.dumps(
                {
                    "title": "T",
                    "url": "u",
                    "body": f"{incident.MARKER}\n**Severity:** P3\n**Phase:** Resolved\n"
                    "**Resolved:** x (2026-11-20T00:00:00Z)\n",
                    "createdAt": "2026-11-19T00:00:00Z",
                    "labels": [],
                }
            )
        if args[:2] == ["pr", "create"]:
            self.pulls.append({args[i]: args[i + 1] for i in range(2, len(args), 2)})
            return "https://example.com/pull/1\n"
        if args[:2] == ["pr", "list"]:
            return "https://example.com/pull/1\n"
        raise AssertionError(f"unexpected gh call: {args}")

    def forget_log_ids(self) -> None:
        """Make the timeline look as an older harness left it: pins that do not name their log."""
        for comment in self.comments:
            comment["body"] = re.sub(r" log=[0-9a-f]{12} -->", " -->", comment["body"])


class Machines:
    """Two machines: a state directory and a site checkout each, one remote and one tracker between them."""

    def __init__(self, homes: dict[str, tuple[Path, Path]], remote: Path, code: Code, monkeypatch):
        self.homes, self.remote, self.code, self.monkeypatch = homes, remote, code, monkeypatch

    def use(self, name: str) -> None:
        state, site = self.homes[name]
        self.monkeypatch.setenv("XDG_STATE_HOME", str(state))
        self.monkeypatch.setenv("SRE_HARNESS_SITE", str(site))

    def record(self, name: str, minute: int, count: int = 2, pin: bool = True) -> None:
        """Take 'count' records from that minute on, then post a timeline entry that pins them."""
        self.use(name)
        for index in range(count):
            audit_hook.append(
                INCIDENT,
                {"v": 1, "ts": f"2026-01-02T03:{minute + index:02d}:00Z", "event": "note", "on": name},
            )
        info = {"id": INCIDENT, "repo": "example-org/incidents", "number": 7, "url": "u", "title": "T"}
        sre_common.write_incident_state({**info, "status": "resolved"})
        if pin:
            timeline.post(info, "action", f"from {name}", "Etc/UTC", None)

    def log(self, name: str) -> bytes:
        self.use(name)
        return audit_hook.spool_path(INCIDENT).read_bytes()

    def log_id(self, name: str) -> str:
        return str(committed_logs.id_of(self.log(name)))

    def commit(self, name: str, *flags: str) -> int:
        self.use(name)
        return audit.main(["commit", "--incident", INCIDENT, *flags])

    def merge(self, branch: str) -> None:
        """Merge an audit branch into the remote's default branch and delete it, as GitHub does."""
        site = self.homes["laptop"][1]
        git(site, "fetch", "-q", "origin")
        git(site, "merge", "-q", "--no-edit", f"origin/{branch}")
        git(site, "push", "-q", "origin", "main")
        git(self.remote, "branch", "-D", branch)
        for _state, checkout in self.homes.values():
            git(checkout, "fetch", "-q", "--prune", "origin")

    def merged(self) -> dict[str, bytes]:
        logs = committed_logs.at_ref(self.remote, "main", Path("audit"), INCIDENT)
        return {str(log.path): log.data for log in logs}


@pytest.fixture
def machines(site, tmp_path, monkeypatch) -> Machines:
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(remote)], check=True, capture_output=True)
    git(site, "init", "-q", "-b", "main")
    git(site, "add", "-A")
    git(site, "-c", "user.email=t@example.com", "-c", "user.name=T", "commit", "-qm", "init")
    git(site, "remote", "add", "origin", str(remote))
    git(site, "push", "-q", "-u", "origin", "main")
    other = tmp_path / "gateway-site"
    subprocess.run(["git", "clone", "-q", str(remote), str(other)], check=True, capture_output=True)
    for checkout in (site, other):
        git(checkout, "config", "user.email", "t@example.com")
        git(checkout, "config", "user.name", "T")
    code = Code()
    monkeypatch.setattr(sre_common, "run_gh", code)
    homes = {"laptop": (tmp_path / "laptop", site), "gateway": (tmp_path / "gateway", other)}
    return Machines(homes, remote, code, monkeypatch)


def last_json(capsys) -> dict:
    return json.loads(capsys.readouterr().out.strip().splitlines()[-1])


def worked_by_both(machines: Machines) -> None:
    """The gateway opens and triages; the laptop attaches and repairs; the gateway goes on."""
    machines.record("gateway", 0)
    machines.record("laptop", 10)
    machines.record("gateway", 20)


class TestTwoLogs:
    @pytest.mark.parametrize("order", [("gateway", "laptop"), ("laptop", "gateway")])
    def test_both_commit_and_verify_clean_in_either_order(self, machines, capsys, order):
        worked_by_both(machines)
        first, second = order
        assert machines.commit(first) == 0
        out = last_json(capsys)
        assert (out["file"], out["branch"]) == (PLAIN, f"audit/{INCIDENT}")
        machines.merge(out["branch"])
        assert machines.commit(second) == 0
        out = last_json(capsys)
        stem = f"{INCIDENT}.{machines.log_id(second)}"
        assert (out["file"], out["branch"]) == (f"audit/{stem}.jsonl", f"audit/{stem}")
        machines.merge(out["branch"])
        assert machines.merged() == {PLAIN: machines.log(first), f"audit/{stem}.jsonl": machines.log(second)}
        for name in order:
            machines.use(name)
            assert audit.main(["verify", "--check-anchors", "--incident", INCIDENT]) == 0
            result = json.loads(capsys.readouterr().out)
            assert result["anchors_checked"] and not result["anchor_mismatches"]
            (other,) = result["other_logs"].values()
            assert other["committed"] and not other["unmatched"]
            assert machines.commit(name) == 0 and last_json(capsys)["status"] == "preserved"

    def test_a_second_log_leaves_a_first_still_waiting_for_its_pull_request_alone(self, machines, capsys):
        worked_by_both(machines)
        assert machines.commit("gateway") == 0
        before = git(machines.remote, "rev-parse", f"audit/{INCIDENT}")
        assert machines.commit("laptop") == 0
        assert last_json(capsys)["branch"] == f"audit/{INCIDENT}.{machines.log_id('laptop')}"
        assert git(machines.remote, "rev-parse", f"audit/{INCIDENT}") == before
        assert machines.commit("laptop") == 0 and last_json(capsys)["status"] == "pending"
        assert machines.commit("gateway") == 0 and last_json(capsys)["status"] == "pending"

    @pytest.mark.parametrize("name", ["gateway", "laptop"])
    def test_a_changed_record_is_still_refused_by_the_logs_own_pin(self, machines, capsys, name):
        worked_by_both(machines)
        machines.use(name)
        path = audit_hook.spool_path(INCIDENT)
        records = [json.loads(line) for line in path.read_text().splitlines()]
        path.write_text(path.read_text().splitlines()[0] + "\n")  # the first record, and so the log id, is kept
        for record in records[1:]:
            audit_hook.append(INCIDENT, {**record, "event": "changed"})
        assert machines.commit(name) == 2
        assert "pinned in the timeline" in capsys.readouterr().err
        assert not audit_hook.is_closed(INCIDENT)

    def test_an_amended_second_log_goes_to_its_own_branch(self, machines, capsys):
        worked_by_both(machines)
        assert machines.commit("gateway") == 0 and machines.commit("laptop") == 0
        audit_hook.append(INCIDENT, {"v": 1, "ts": "2026-01-02T04:00:00Z", "event": "late"})
        assert machines.commit("laptop") == 2
        capsys.readouterr()
        assert machines.commit("laptop", "--amend") == 0
        out = last_json(capsys)
        assert out["status"] == "amended"
        assert git(machines.remote, "show", f"{out['branch']}:{out['file']}").encode() == machines.log("laptop")


class TestWhatThePullRequestSays:
    def test_a_pin_of_a_log_not_committed_is_flagged_and_does_not_refuse(self, machines, capsys):
        worked_by_both(machines)
        assert machines.commit("gateway") == 0
        note = f"WARNING: 1 timeline pin(s) name log {machines.log_id('laptop')}, which is not committed."
        assert any(line.startswith(note) for line in last_json(capsys)["notes"])
        assert (
            note in machines.code.pulls[0]["--body"]
            and "2 timeline pin(s) compared" in machines.code.pulls[0]["--body"]
        )

    def test_a_log_no_pin_names_is_flagged(self, machines, capsys):
        machines.record("gateway", 0, count=20)
        machines.record("laptop", 10, pin=False)
        assert machines.commit("gateway") == 0
        machines.merge(f"audit/{INCIDENT}")
        capsys.readouterr()
        assert machines.commit("laptop") == 0
        body = machines.code.pulls[-1]["--body"]
        assert "WARNING: no timeline pin names this log" in body and "This is a second log" in body
        assert "1 timeline pin(s) name log" in body and "already committed; all match" in body

    def test_a_committed_log_that_does_not_match_its_pins_is_flagged(self, machines, capsys):
        worked_by_both(machines)
        machines.use("laptop")
        body = machines.code.comments[0]["body"]
        machines.code.comments[0]["body"] = re.sub(r"audit=[0-9a-f]{64}", f"audit={'f' * 64}", body)
        gateway = committed_logs.CommittedLog(Path(PLAIN), machines.log("gateway"))
        machines.use("laptop")
        state = {"id": INCIDENT, "repo": "r", "number": 7}
        pinned = log_pins.check_anchors(state, audit.read_log(INCIDENT), None, [gateway])
        assert not pinned["anchor_mismatches"]
        assert any("do not match its committed file" in note for note in log_pins.pin_notes(pinned))
        capsys.readouterr()

    def test_one_machine_has_no_warning(self, machines, capsys):
        machines.record("gateway", 0)
        assert machines.commit("gateway") == 0
        assert last_json(capsys)["notes"] == ["1 timeline pin(s) compared with this log; all match."]


class TestPinsFromBeforeLogsHadIds:
    def test_the_incidents_122_shape_commits(self, machines, capsys):
        """The gateway's log is merged, no pin names its log, and the laptop's own log still has to land."""
        worked_by_both(machines)
        assert machines.commit("gateway") == 0
        machines.merge(f"audit/{INCIDENT}")
        machines.code.forget_log_ids()
        capsys.readouterr()
        assert machines.commit("laptop") == 0
        out = last_json(capsys)
        assert out["file"] == f"audit/{INCIDENT}.{machines.log_id('laptop')}.jsonl"
        assert not any("WARNING" in note for note in out["notes"])

    def test_a_pin_found_in_no_known_log_refuses(self, machines, capsys):
        worked_by_both(machines)
        machines.code.forget_log_ids()
        assert machines.commit("laptop") == 2, "the gateway's log is not committed, so its pins fit nothing"
        assert "pinned in the timeline" in capsys.readouterr().err


class TestLeftoversAreNotSecondLogs:
    """ADR 0028 holds: a spool started after commit is never committed."""

    def test_a_spool_that_began_after_the_first_log_ended_is_refused(self, machines, capsys):
        machines.record("gateway", 0)
        assert machines.commit("gateway") == 0
        machines.merge(f"audit/{INCIDENT}")
        capsys.readouterr()
        machines.record("laptop", 30, pin=False)
        assert machines.commit("laptop") == 2
        err = capsys.readouterr().err
        assert "not overwriting an audit record" in err and "--discard-spool" in err

    def test_a_retired_machine_is_refused_even_when_its_spool_overlaps(self, machines, capsys):
        worked_by_both(machines)
        assert machines.commit("gateway") == 0
        machines.merge(f"audit/{INCIDENT}")
        machines.use("laptop")
        state_gc.retire(INCIDENT, b"", "gc")
        assert machines.commit("laptop") == 2
        assert "not overwriting" in capsys.readouterr().err

    def test_a_log_begun_on_a_machine_that_already_committed_is_refused(self, machines, capsys):
        worked_by_both(machines)
        assert machines.commit("gateway") == 0
        machines.merge(f"audit/{INCIDENT}")
        path = audit_hook.spool_path(INCIDENT)
        path.unlink()
        audit_hook.append(INCIDENT, {"v": 1, "ts": "2026-01-02T03:05:00Z", "event": "stray"})
        assert audit_hook.is_closed(INCIDENT) and machines.commit("gateway") == 2
        assert "not overwriting" in capsys.readouterr().err

    def test_offline_cannot_tell_so_it_refuses(self, machines, capsys):
        worked_by_both(machines)
        assert machines.commit("gateway") == 0
        machines.merge(f"audit/{INCIDENT}")
        assert machines.commit("laptop", "--offline") == 2
        assert "without --offline" in capsys.readouterr().err


class TestClearing:
    @pytest.fixture
    def both_merged(self, machines, capsys) -> Machines:
        worked_by_both(machines)
        for name in ("gateway", "laptop"):
            assert machines.commit(name) == 0
            machines.merge(last_json(capsys)["branch"])
        return machines

    def test_gc_keeps_a_second_log_until_its_own_file_is_merged(self, machines, capsys):
        worked_by_both(machines)
        assert machines.commit("gateway") == 0
        machines.merge(f"audit/{INCIDENT}")
        assert machines.commit("laptop") == 0
        branch = last_json(capsys)["branch"]
        assert incident.main(["gc", "--apply", "--incident", INCIDENT]) == 0
        kept = json.loads(capsys.readouterr().out)["kept"]
        assert "it is another log" in kept[0]["reason"] and audit_hook.spool_path(INCIDENT).is_file()
        machines.merge(branch)
        machines.use("laptop")
        assert incident.main(["gc", "--apply", "--incident", INCIDENT]) == 0
        assert json.loads(capsys.readouterr().out)["cleared"] == [INCIDENT]

    @pytest.mark.parametrize("name", ["gateway", "laptop"])
    def test_reopen_after_gc_continues_this_machines_own_log(self, both_merged, capsys, name):
        own = both_merged.log(name)
        assert incident.main(["gc", "--apply", "--incident", INCIDENT]) == 0
        assert not audit_hook.spool_path(INCIDENT).exists()
        assert incident.main(["attach", INCIDENT, "--reopen"]) == 0
        assert audit_hook.spool_path(INCIDENT).read_bytes().startswith(own)
        incident_state = sre_common.read_incident_state(INCIDENT)
        sre_common.write_incident_state({**incident_state, "status": "resolved"})
        capsys.readouterr()
        assert both_merged.commit(name) == 0
        out = last_json(capsys)
        assert out["status"] == "committed" and both_merged.merged()[out["file"]] == own
        both_merged.merge(out["branch"])
        assert both_merged.merged()[out["file"]].startswith(own)

    def test_discard_refuses_a_log_the_timeline_pinned(self, machines, capsys):
        worked_by_both(machines)
        assert machines.commit("gateway") == 0
        machines.merge(f"audit/{INCIDENT}")
        machines.use("laptop")
        capsys.readouterr()
        assert incident.main(["gc", "--discard-spool", "--incident", INCIDENT, "--apply"]) == 1
        reason = json.loads(capsys.readouterr().out)["reason"]
        assert "second log" in reason and "audit.py commit" in reason
        assert audit_hook.spool_path(INCIDENT).is_file()

    def discard(self, capsys) -> str:
        capsys.readouterr()
        assert incident.main(["gc", "--discard-spool", "--incident", INCIDENT, "--apply"]) == 1
        assert audit_hook.spool_path(INCIDENT).is_file()
        return json.loads(capsys.readouterr().out)["reason"]

    def test_discard_refuses_a_damaged_log_whose_pins_name_it(self, machines, capsys):
        worked_by_both(machines)
        assert machines.commit("gateway") == 0
        machines.merge(f"audit/{INCIDENT}")
        machines.use("laptop")
        path = audit_hook.spool_path(INCIDENT)
        path.write_text(path.read_text().splitlines()[0] + "\n")
        assert "pinned" in self.discard(capsys)

    @pytest.mark.parametrize("name", ["gateway", "laptop"])
    def test_discard_refuses_pinned_records_that_continue_a_merged_log(self, both_merged, capsys, name):
        both_merged.record(name, 40)
        assert "pinned" in self.discard(capsys)


class TestPromotedTriage:  # pylint: disable=too-few-public-methods
    def test_a_cleared_triage_is_found_in_whichever_of_its_logs_it_was(self, machines):
        worked_by_both(machines)
        gateway, laptop = machines.log("gateway"), machines.log("laptop")
        site = machines.homes["laptop"][1]
        (site / "audit").mkdir(exist_ok=True)
        (site / PLAIN).write_bytes(gateway)
        (site / f"audit/{INCIDENT}.{committed_logs.id_of(laptop)}.jsonl").write_bytes(laptop)
        git(site, "add", "-A")
        git(site, "commit", "-qm", "both")
        machines.use("laptop")
        count, head = audit_hook.head(INCIDENT) or (0, "")
        audit_hook.self_report("incidents-9", "promoted_from", source=INCIDENT, source_records=count, source_head=head)
        audit._check_cleared_triage({"id": "incidents-9"}, INCIDENT, site, ("main", Path(PLAIN)))  # pylint: disable=protected-access


class TestMarker:
    MOMENT = sre_common.parse_utc("2026-01-02T03:04:05Z")

    def test_the_marker_names_the_log_and_is_read_back(self):
        body = timeline.render("action", "x", self.MOMENT, "Etc/UTC", (12, "a" * 64, "b" * 12))
        assert body.splitlines()[0].endswith(f"n=12 log={'b' * 12} -->")
        entry = timeline.parse(body, "2026-01-02T03:05:00Z", "o")
        assert entry["audit_anchor"] == {"records": 12, "head": "a" * 64, "log": "b" * 12}

    @pytest.mark.parametrize("bad", ["log=xyz", "log=" + "a" * 11, "log=" + "A" * 12])
    def test_a_malformed_log_id_is_not_a_marker(self, bad):
        body = timeline.render("action", "x", self.MOMENT, "Etc/UTC", (12, "a" * 64, "b" * 12))
        assert timeline.parse(body.replace("log=" + "b" * 12, bad), "2026-01-02T03:05:00Z", "o")["type"] == "note"


class TestTheCallThatAttaches:
    """Capture starts when the attach call completes, so that call has a completion and no attempt."""

    @staticmethod
    def entries(*records: dict) -> list:
        return [(json.dumps(record), {"ts": "2026-01-02T03:04:05Z", "capture": "hook", **record}) for record in records]

    @staticmethod
    def bash(event: str, command: str) -> dict:
        return {"event": event, "tool": "Bash", "session": "s", "input": {"command": command}}

    def test_a_change_made_in_it_is_reported(self):
        command = "uv run scripts/incident.py attach incidents-7; ssh node1 sudo umount /data"
        found = audit.unauthorised_mutations(self.entries(self.bash("complete", command)))
        assert [item["command"] for item in found] == [command]

    def test_an_ordinary_call_is_reported_once(self):
        calls = [self.bash(event, "kubectl delete pod x") for event in ("attempt", "complete")]
        assert len(audit.unauthorised_mutations(self.entries(*calls))) == 1
        assert len(audit.unauthorised_mutations(self.entries(*calls, *calls))) == 2

    def test_an_approval_recorded_first_still_covers_it(self):
        approval = {"event": "approval", "capture": "self-reported", "command": "kubectl delete pod x"}
        assert not audit.unauthorised_mutations(self.entries(approval, self.bash("complete", "kubectl delete pod x")))

    def test_it_is_also_checked_for_touching_the_state_directory(self):
        call = self.bash("complete", "rm ~/.local/state/sre-harness/audit/x")
        assert len(audit.state_dir_access(self.entries(call))) == 1
