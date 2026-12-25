"""The harness's own reads and a time zone in the read-only judge (homelabia#723, ADR 0040)."""

from __future__ import annotations

from pathlib import Path

import chat_policy
import pytest
import read_only
import tool_policy

SCRIPTS = Path("/opt/plugin/scripts")


@pytest.fixture
def home(tmp_path):
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "id_ed25519").write_text("secret", encoding="utf-8")
    (tmp_path / "site").mkdir()
    (tmp_path / "site" / "notes.md").write_text("hello\n", encoding="utf-8")
    (tmp_path / "leaky").mkdir()
    (tmp_path / "leaky" / ".env").write_text("TOKEN=x\n", encoding="utf-8")
    (tmp_path / "leaky" / "readme").write_text("hi\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def policy(home):
    return tool_policy.Policy.from_rules(chat_policy.rules({}, SCRIPTS), home=home)


# --- harness scripts and a time zone (homelabia#723) ----------------------------------------


@pytest.fixture
def deployed(monkeypatch, tmp_path):
    """A plugin directory with one script reached by a link, as the judge's own scripts directory."""
    scripts = tmp_path / "plugin" / "scripts"
    scripts.mkdir(parents=True)
    for name in ("kube_read.py", "slo.py"):
        (scripts / name).write_text("", encoding="utf-8")
    (tmp_path / "linked").symlink_to(scripts)
    (scripts / "catalog_check.py").symlink_to(tmp_path / "leaky" / "readme")
    monkeypatch.setattr(chat_policy, "SCRIPTS", scripts)
    return scripts


def filled(command, home, scripts):
    return command.replace("{home}", str(home)).replace("{s}", str(scripts))


@pytest.mark.parametrize("cwd_known", [True, False])
@pytest.mark.parametrize(
    "command",
    [
        "uv run {s}/kube_read.py get pods -n observability 2>&1 | head -40",
        "uv run {s}/kube_read.py get nodes 2>&1; uv run {s}/kube_read.py get pvc -A 2>&1 | grep -v Bound",
        "uv run {s}/kube_read.py get pods -o 'jsonpath={.items[*].metadata.name}' | tr ' ' x | sort | uniq -c",
        "uv run {s}/kube_read.py logs web-0 --tail 50 2>/dev/null | tail -n 5",
        "uv run {s}/slo.py status --service component:web 2>&1 | head",
        "uv run {s}/slo.py status --slo=web-availability; echo ===; uv run {s}/slo.py check",
        "uv run {s}/incident.py status --incident example-7 | grep severity",
        "uv run {s}/audit.py show --incident example-7 | head",
        "uv run {s}/audit.py verify --incident example-7 --check-anchors | head -20",
        "uv run {s}/validate_site.py --json | wc -l",
        "TZ=Australia/Brisbane date -d @1798164600 '+%F %T'",
        "TZ=America/Argentina/Buenos_Aires date; TZ=Etc/GMT+10 date | cat",
        "TZ=UTC ls -l {home}/site",
        # The form to use in place of a loop.
        "date -d @1798164600 '+%F %T'; date -d @1798164900 '+%F %T'",
        "date --date @1798164600 +%s; date -u -d 'yesterday' +%F",
    ],
)
def test_harness_reads_and_a_zone_run_without_asking(policy, home, deployed, command, cwd_known):
    line = filled(command, home, deployed)
    result = read_only.judge(line, policy, home / "site" if cwd_known else None)
    assert result.read_only, f"{command!r} asked: {result.reason}"
    assert not read_only.changes_directory(line)


K = "uv run {s}/kube_read.py get pods"


@pytest.mark.parametrize(
    "command",
    [
        # Another spelling of the script, or of uv.
        "uv run {home}/linked/kube_read.py get pods | head",
        "uv run {s}/../scripts/kube_read.py get pods | head",
        "uv run {s}/./kube_read.py get pods | head",
        "uv run {s}//kube_read.py get pods | head",
        "uv run {s}/sub/kube_read.py get pods | head",
        "uv run {s}/catalog_check.py | head",
        "uv run plugin/scripts/kube_read.py get pods | head",
        "uv run kube_read.py get pods | head",
        "uv run /tmp/kube_read.py get pods | head",
        "uv run '{s}/kube_read.py' get pods | head",
        "uv 'run' {s}/kube_read.py get pods | head",
        "'uv' run {s}/kube_read.py get pods | head",
        "/usr/bin/uv run {s}/kube_read.py get pods | head",
        "uvx {s}/kube_read.py get pods | head",
        "python3 {s}/kube_read.py get pods | head",
        "{s}/kube_read.py get pods | head",
        "uv",
        "uv run",
        "uv run -",
        "uv pip install x",
        # An option of uv.
        "uv run --with x {s}/kube_read.py get pods",
        "uv run -q {s}/kube_read.py get pods",
        "uv run -- {s}/kube_read.py get pods",
        "uv --directory /tmp run {s}/kube_read.py get pods",
        "uv run python -c 'print(1)'",
        # A script, subcommand or option that writes, sends, or names a path.
        "uv run {s}/slo.py generate | head",
        "uv run {s}/slo.py generate --check | head",
        "uv run {s}/slo.py dashboard | head",
        "uv run {s}/slo.py | head",
        "uv run {s}/slo.py 'status' | head",
        "uv run {s}/slo.py stat* | head",
        "uv run {s}/slo.py --site /tmp/x status | head",
        "uv run {s}/slo.py status --site /tmp/x | head",
        "uv run {s}/slo.py status --serv web | head",
        "uv run {s}/timeline.py add --type action --text x 2>&1 | tail -1",
        "uv run {s}/timeline.py list --incident example-7 | tail",
        "uv run {s}/timeline.py export --out /tmp/x | tail",
        "uv run {s}/incident.py set --severity P1 | head",
        "uv run {s}/incident.py open --title x --severity P1 | head",
        "uv run {s}/incident.py close | head",
        "uv run {s}/incident.py gc | head",
        "uv run {s}/incident.py status --incident ../../x | head",
        "uv run {s}/incident.py status --incident=/tmp/x | head",
        "uv run {s}/audit.py record --kind approval --text x | head",
        "uv run {s}/audit.py commit --incident example-7 | tail",
        "uv run {s}/audit.py --incident example-7 show | head",
        "uv run {s}/autonomy.py match --command x | head",
        "uv run {s}/autonomy.py run --command x | head",
        "uv run {s}/validate_site.py --site /tmp/x | head",
        "uv run {s}/validate_site.py --site=/tmp/x | head",
        "uv run {s}/chart.py prom up -o /tmp/x.png 2>&1 | tail",
        "uv run {s}/share.py /tmp/x.png | tail",
        "uv run {s}/assist.py severity --impact x | tail",
        "uv run {s}/read_only.py | head",
        # What the shell would change before the script sees it.
        K + " {s}/* | head",
        K + " $NS | head",
        K + " $(id) | head",
        "cd {home}/site && " + K,
        "cd {home}/site && " + K + " | head",
        # Where the output goes.
        K + " | tee out",
        K + " | sort -o out",
        K + " | sh",
        K + " | xargs rm",
        K + " | python3 -c 'print(1)'",
        K + " | awk '{print}'",
        K + " | jq .",
        K + " | tail -f",
        K + " | grep -f {home}/.ssh/id_ed25519",
        K + " | grep -r TOKEN {home}/leaky",
        K + " | cat - {home}/.ssh/id_ed25519",
        K + " > out",
        K + " >> out",
        K + " 2> out",
        K + " &> out",
        K + " |& head",
        K + " &",
        K + " && rm notes.md",
        K + "\nid",
        K + " # comment",
        K + " <<EOF",
        "rm notes.md; " + K,
        # Any other variable, and any other place for this one.
        "PATH=/tmp date",
        "LD_PRELOAD=/tmp/x.so date",
        "GIT_PAGER=sh git log",
        "X=1 date",
        "TZDIR=/tmp date",
        "LC_ALL=C date",
        "TZ=UTC",
        "TZ=UTC; date",
        "TZ= date",
        "TZ=:/etc/x date",
        "TZ=:UTC date",
        "TZ=/etc/x date",
        "TZ=../x date",
        "TZ=a/../x date",
        "TZ=~/x date",
        "TZ=a/b/c/d date",
        "TZ=a//b date",
        "TZ=$(id) date",
        "TZ=$X date",
        "TZ=`id` date",
        "TZ=U* date",
        "TZ+=UTC date",
        "TZ='UTC' date",
        "'TZ=UTC' date",
        "TZ=UTC TZ=UTC date",
        "TZ=UTC X=1 date",
        "X=1 TZ=UTC date",
        "TZ=UTC cd {home}/site",
        "TZ=UTC cd {home}/site && ls",
        "TZ=UTC echo x",
        "TZ=UTC printf x",
        "TZ=UTC eval ls",
        "TZ=UTC command date",
        "TZ=UTC sh",
        "TZ=UTC 'date'",
        "TZ=UTC date 010100002020",
        "TZ=UTC date -s x",
        "TZ=UTC cat {home}/.ssh/id_ed25519",
        "TZ=UTC " + K,
        "env TZ=UTC date",
        "export TZ=UTC",
        "export TZ=UTC; date",
        "date TZ=UTC",
        # Loops, whatever is in them.
        "for t in 1798164600 1798164900; do date -d @$t; done",
        "for t in 1 2; do date; done",
        "for t in $(cat notes.md); do date; done",
        "for f in *; do cat $f; done",
        "for c in ls id; do $c; done",
        "for t in 1; do date; done > out",
        "for a in 1; do for b in 2; do date; done; done",
        "while true; do date; done",
        "uv run - <<EOF\nprint(1)\nEOF",
    ],
)
def test_near_harness_reads_and_zones_still_ask(policy, home, deployed, command):
    line = filled(command, home, deployed)
    for cwd in (home / "site", None):
        result = read_only.judge(line, policy, cwd)
        assert not result.read_only, f"{command!r} was judged read-only: {result.reason}"
        assert result.reason


@pytest.mark.parametrize(
    "command",
    ["TZ=UTC cd /tmp", "TZ=a/b eval ls", "TZ=UTC echo x", "TZ=/a/b date", "TZ=UTC", "TZ=UTC X=/a cd /tmp"],
)
def test_a_zone_before_anything_else_may_move_the_shell(command):
    assert read_only.changes_directory(command)


def test_the_date_given_to_date_is_not_a_file_but_the_next_word_is_judged(policy):
    assert read_only.judge("date -d tomorrow", policy, None).read_only
    for command in ("date -d -d -fnames", "date -d x -f names", "date -d x -r names"):
        assert not read_only.judge(command, policy, None).read_only, command


def test_the_reason_names_the_harness_script(policy, home, deployed):
    line = f"uv run {deployed}/kube_read.py get pods 2>&1 | head"
    assert read_only.judge(line, policy, home / "site").reason == "read-only: kube_read.py, head"


def test_every_harness_read_already_runs_alone_in_every_kind_of_session():
    """The judge serves incidents, triages and questions, so its table may hold nothing one of them is denied."""
    for call in read_only.HARNESS_READS:
        command = f"uv run {SCRIPTS / call[0]} {' '.join(call[1:])}".strip()
        for rules in (chat_policy.rules, chat_policy.triage_rules, chat_policy.question_rules):
            policy = tool_policy.Policy.from_rules(rules({}, SCRIPTS))
            assert tool_policy.decide(policy, "Bash", {"command": command}, Path("/")).decision == tool_policy.ALLOW
