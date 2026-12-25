"""The read-only judge: which shell commands the gateway may run without asking (homelabia#656, ADR 0040)."""

from __future__ import annotations

from pathlib import Path

import chat_policy
import pytest
import read_only
import read_options
import tool_policy

SCRIPTS = Path("/opt/plugin/scripts")


@pytest.fixture
def home(tmp_path):
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "id_ed25519").write_text("secret", encoding="utf-8")
    site = tmp_path / "site"
    (site / "catalog" / "services").mkdir(parents=True)
    (site / "catalog" / "services" / "web.yaml").write_text("x: 1\n", encoding="utf-8")
    (site / "catalog" / "services" / "db.yaml").write_text("x: 1\n", encoding="utf-8")
    (site / "notes.md").write_text("hello\n", encoding="utf-8")
    (site / "innocent").symlink_to(tmp_path / ".ssh" / "id_ed25519")
    (site / "keys").symlink_to(tmp_path / ".ssh")
    leaky = tmp_path / "leaky"
    leaky.mkdir()
    (leaky / ".env").write_text("TOKEN=x\n", encoding="utf-8")
    (leaky / "readme").write_text("hi\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def policy(home):
    return tool_policy.Policy.from_rules(chat_policy.rules({}, SCRIPTS), home=home)


def verdict(policy, home, command):
    return read_only.judge(command, policy, home / "site")


def passes(policy, home, command) -> bool:
    return verdict(policy, home, command).read_only


# --- what must still ask ---------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        # Reading what the deny list protects, however it is named.
        "cat ~/.ssh/id_ed25519",
        "cat {home}/.ssh/id_ed25519",
        "cat innocent",
        "cat keys/id_ed25519",
        "ls keys",
        "head -c 100 ../.ssh/id_ed25519",
        "cd ~/.ssh && cat id_ed25519",
        "cd keys && ls",
        "cd .. && cat .ssh/id_ed25519",
        "grep -r TOKEN {home}/leaky",
        "grep -rn TOKEN ../leaky",
        "grep -R TOKEN ../leaky",
        "grep --recursive TOKEN ../leaky",
        "ls -R {home}/leaky",
        "du -a {home}/leaky",
        "cat ../leaky/.env",
        "cat ../leaky/*",
        "cat ../leaky/.e*",
        "grep -f ~/.ssh/id_ed25519 notes.md",
        "grep -f{home}/.ssh/id_ed25519 notes.md",
        "grep --file={home}/.ssh/id_ed25519 notes.md",
        "wc --files0-from=~/.ssh/id_ed25519",
        "diff -r ../leaky notes.md",
        "cat /proc/self/environ",
        "cat /proc/1/environ",
        "head /run/secrets/slack-bot-token",
        "ls /run/secrets",
        "ls /run/sec*/",
        "cat /run/sec*/token",
        "cat /run/sre-github/token",
        "git -C {home}/leaky log",
        # A device stalls the turn.
        "cat /dev/zero",
        "head -c 10 /dev/urandom",
        "cd /dev && cat tty",
        # Writing, or running something else.
        "sort -o out notes.md",
        "sort --output=out notes.md",
        "sort -T /tmp notes.md",
        "sort --compress-program=sh notes.md",
        "uniq notes.md out",
        "sed -i s/a/b/ notes.md",
        "sed -n 'w out' notes.md",
        "sed -n '1,5w out' notes.md",
        "sed -n 'e id' notes.md",
        "sed -n -f script.sed notes.md",
        "sed 's/a/b/' notes.md",
        "sed -n 's/a/b/p' notes.md",
        "tail -f notes.md",
        "tail -F notes.md",
        "tail --follow notes.md",
        "file -C -m magic",
        "date -s 2020-01-01",
        "date --set=2020-01-01",
        # The operand form sets the clock too, wherever it stands.
        "date 010100002020",
        "date -u 010100002020",
        "date -d x 010100002020",
        "date -d -d 010100002020",
        "date +%F 010100002020",
        # printf is the shell's own, and -v sets a variable in it.
        "printf -v HOME /tmp",
        "printf -vHOME /tmp",
        "printf '-v' HOME /tmp; cat notes.md",
        "hostname evil",
        "hostname -F name",
        "ps eww",
        "ps auxe",
        "systemctl restart web",
        "systemctl stop web",
        "systemctl -H other status web",
        "systemctl --host=other status web",
        "systemctl --user status web",
        "git push",
        "git -c core.pager=sh log",
        "git diff --no-index a b",
        "git log --output=out",
        "git diff --ext-diff",
        "git --git-dir=/x log",
        "git checkout main",
        "echo x > out",
        "echo x >> notes.md",
        "cat notes.md > out",
        "cat < notes.md",
        "ls 2>out",
        "ls 2> out",
        "ls >&2",
        "ls 1>&2",
        "ls &> /dev/null",
        # Shapes a shell expands or treats specially.
        "cat $HOME/.ssh/id_ed25519",
        "cat '$HOME'",
        "S=/opt/x cat notes.md",
        "cat `echo notes.md`",
        "cat $(echo notes.md)",
        "diff <(cat a) b",
        "cat notes.md &",
        "cat notes.md & id",
        "ls\nid",
        "ls\\\nid",
        "cat not\\es.md",
        "cat {notes,x}.md",
        "(cat notes.md)",
        "! cat notes.md",
        "cat notes.md # comment",
        "cat ~root/.bashrc",
        "for f in a b; do cat $f; done",
        "cat notes.md;; id",
        "cat notes.md |& head",
        "| head",
        "cat notes.md |",
        "cat 'notes.md",
        'cat "notes.md',
        "",
        # Not read-only programs, or not by their bare name.
        "rm notes.md",
        "tee out",
        "awk '{print}' notes.md",
        "find . -name x",
        "xargs cat",
        "env",
        "bash -c 'cat notes.md'",
        "/tmp/cat notes.md",
        "./cat notes.md",
        "'cat' notes.md",
        "ca* notes.md",
        "jq -n env",
        "kubectl get pods",
        "ssh macro uptime",
        "uv run /opt/plugin/scripts/incident.py status",
        "cat notes.md | sh",
        "cat notes.md | tee out",
        "ls && rm notes.md",
        "ls; rm notes.md",
        "ls || rm notes.md",
        "cd /tmp && cd /",
        "ls && cd /tmp",
        "cd",
        "cd a b",
        "cd -",
    ],
)
def test_these_still_ask(policy, home, command):
    result = verdict(policy, home, command.replace("{home}", str(home)))
    assert not result.read_only, f"{command!r} was judged read-only: {result.reason}"
    assert result.reason


# --- what may run without asking ---------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cat notes.md",
        "cat {home}/site/notes.md",
        "cat ~/site/notes.md",
        "grep -n -i -A20 '^## Severity' notes.md | head -60",
        'grep -n -i "P1\\|P2\\|P3\\|P4" notes.md | head -30',
        "cd {home}/site && grep -rn macro catalog/services/*.yaml | head -40",
        "cd catalog && ls -l",
        "ls -R catalog | head -60; echo ---; ls catalog/services",
        "sed -n '1,80p' notes.md 2>/dev/null | grep -n -A25 -i severity",
        "sed -n 1,120p notes.md",
        "sed -n '/^## /p' notes.md",
        "sed -n -e 1,5p -e 9q notes.md",
        "sed -nE '/a|b/Ip' notes.md",
        "ls -la catalog 2>&1",
        "ls catalog >/dev/null 2>&1 && echo yes || echo no",
        "head -n 5 notes.md; tail -n 3 notes.md",
        "tail -n 20 notes.md",
        "tail -20 notes.md",
        "wc -l notes.md",
        "sort notes.md | uniq -c | sort -rn | head",
        "uniq -f 1 notes.md",
        "cut -d: -f1 notes.md | tr a-z A-Z",
        "stat notes.md",
        "file notes.md",
        "du -sh catalog",
        "df -h /",
        "free -m",
        "uptime",
        "date -u",
        "date -u +%F",
        "date -ud @1 '+%F %T'",
        "date --date @1 +%s",
        "date -r notes.md +%F",
        "id",
        "whoami",
        "hostname",
        "hostname -f",
        "lsblk -o NAME,KNAME,SIZE,TYPE,MOUNTPOINTS",
        "ps aux",
        "ps -eo pid,user,cmd --sort=-pcpu",
        "ps -o pid,etime,time -p 1",
        "systemctl status web --no-pager",
        "systemctl list-timers --all --no-pager",
        "systemctl cat postgresql-backup.service --no-pager",
        "systemctl is-active web",
        "echo hello",
        "printf '%s\\n' x",
        "diff notes.md catalog/services/web.yaml",
        "grep -c x catalog/services/*.yaml",
        "cat ~",
    ],
)
def test_these_run_without_asking(policy, home, command):
    result = verdict(policy, home, command.replace("{home}", str(home)))
    assert result.read_only, f"{command!r} asked: {result.reason}"
    assert result.reason.startswith("read-only: ")


def test_the_reason_names_the_programs(policy, home):
    assert verdict(policy, home, "cd catalog && grep -rn x . | head").reason == "read-only: cd, grep, head"


def test_a_glob_is_checked_against_every_match(policy, home):
    (home / "site" / "catalog" / "services" / "x.env").write_text("TOKEN=x\n", encoding="utf-8")
    assert not passes(policy, home, "cat catalog/services/*")
    assert passes(policy, home, "cat catalog/services/*.yaml")


def test_git_reads_a_repository_tree(policy, home):
    repo = home / "repo"
    repo.mkdir()
    (repo / "README").write_text("x\n", encoding="utf-8")
    assert passes(policy, home, f"git -C {repo} log -1 --format=%cd")
    assert passes(policy, home, f"git -C {repo} status --short --branch")
    (repo / ".env").write_text("TOKEN=x\n", encoding="utf-8")
    assert not passes(policy, home, f"git -C {repo} show HEAD:.env")


def test_a_site_allow_rule_does_not_widen_the_table(home):
    site = tool_policy.Policy.from_rules(chat_policy.rules({"allow": ["Bash(ssh macro uptime)"]}, SCRIPTS), home=home)
    assert not read_only.judge("ssh macro uptime", site, home / "site").read_only


def test_the_secrets_directory_named_by_the_environment_is_denied(home, monkeypatch, tmp_path_factory):
    secrets = tmp_path_factory.mktemp("secrets")
    (secrets / "key").write_text("x", encoding="utf-8")
    monkeypatch.setenv(chat_policy.SECRETS_DIR_ENV, str(secrets))
    policy = tool_policy.Policy.from_rules(chat_policy.rules({}, SCRIPTS), home=home)
    assert not read_only.judge(f"cat {secrets}/key", policy, home / "site").read_only


# --- ssh (homelabia#664, ADR 0042) -------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        # Plain reads that would pass on this host.
        "ssh host-a uptime",
        "ssh host-a df -h",
        "ssh host-a 'df -h'",
        "ssh host-a 'ls -l /var/log/sysstat; systemctl is-enabled sysstat; grep ENABLED /etc/default/sysstat'",
        "ssh host-a 'cat /etc/hostname' | head -1",
        "ls && ssh host-a uptime",
        "ls; ssh host-a uptime",
        "/usr/bin/ssh host-a uptime",
        "ssh ops@host-a uptime",
        "ssh host-a",
        # The other shapes in past incidents: root, a second carrier, a vendor tool.
        "ssh host-a 'sudo journalctl -u app-x --since \"15 min ago\" --no-pager | tail -40'",
        "ssh host-a 'sudo kubectl -n ns exec pod-x -c main -- curl -s http://localhost:9501/v1/replicas'",
        "ssh host-a 'sudo crictl pods --name app-x -o table'",
        "ssh host-a 'LC_ALL=C sar -A -f /var/log/sysstat/sa08'",
        "ssh -G host-a | grep -E '^(user|hostname) '",
        # Mutations, alone and behind a read.
        "ssh host-a 'sudo kubectl cordon host-a && sudo snap restart app-x'",
        "ssh host-a 'sudo kubectl -n ns scale deploy/app-x --replicas=0'",
        "ssh host-a 'sudo crictl inspectp abc123 | grep state && sudo crictl rmp abc123'",
        "ssh host-a 'ls; rm -rf /srv/x'",
        # Options that run a local program, forward a port or read another configuration.
        "ssh -o ProxyCommand=/tmp/x host-a uptime",
        "ssh -oProxyCommand=/tmp/x host-a uptime",
        "ssh -F /tmp/config host-a uptime",
        "ssh -L 8080:localhost:80 host-a uptime",
        "ssh -R 8080:localhost:80 host-a uptime",
        "ssh -D 1080 host-a uptime",
        "ssh -J host-b host-a uptime",
    ],
)
def test_a_command_over_ssh_always_asks(policy, home, command):
    assert not passes(policy, home, command)


# --- the scanner -----------------------------------------------------------------------


def test_quotes_keep_operators_and_globs_literal():
    segments = read_only.split("grep 'a|b;c*' x | head")
    assert [[w.text for w in s] for s in segments] == [["grep", "a|b;c*", "x"], ["head"]]
    assert not segments[0][1].glob


def test_double_quotes_keep_a_backslash_unless_it_escapes():
    assert read_only.split(r'grep "a\|b" "q\"x"')[0][1].text == r"a\|b"
    assert read_only.split(r'grep "a\|b" "q\"x"')[0][2].text == 'q"x'


def test_the_allowed_redirects_are_dropped():
    segments = read_only.split("ls x 2>&1 >/dev/null 2> /dev/null 1>/dev/null")
    assert [w.text for w in segments[0]] == ["ls", "x"]


@pytest.mark.parametrize("line", ["ls 2>&1x", "ls 3>/dev/null", "ls >/dev/nullx", "ls '2'>/dev/null"])
def test_near_misses_of_a_redirect_are_refused(line):
    with pytest.raises(read_only.Refused):
        read_only.split(line)


# --- found by the security review of #118 -----------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        # GNU long options are taken by any unambiguous prefix.
        "sort --out=/tmp/x notes.md",
        "sort --outp /tmp/x notes.md",
        "sort --compress=sh notes.md",
        "sort --temp /tmp notes.md",
        "tail --foll notes.md",
        "git log --out=x",
        "git diff --ext",
        # A file of file names, or a pipe of them, is read where no path check sees it.
        "printf '{home}/.ssh/id_ed25519' | sort --files0-from=-",
        "sort --files0 list",
        "wc --files0-from=list",
        "du --files0-from=list",
        "file -f list",
        "file --files-from list",
        # grep reads a tree with any spelling of recursion.
        "grep --recur TOKEN {home}/leaky",
        "grep -d recurse TOKEN {home}/leaky",
        "grep --directories=recurse TOKEN {home}/leaky",
        # With no operand, a recursive program reads the directory it runs in.
        "cd {home} && grep -r BEGIN",
        "cd {home}/leaky && grep -r TOKEN",
        "cd {home}/leaky && grep -rA 3 TOKEN",
        "cd {home}/leaky && grep -rA1e TOKEN",
        "cd {home}/leaky && grep -r -e TOKEN",
        "cd {home}/leaky && grep --recursive --max-count 1 TOKEN",
        "cd {home}/leaky && du",
        "cd {home}/leaky && du -d 1",
        "cd {home} && ls -R",
        # In '-p1o' the value of -p is '1o', so 'e' is the BSD option that prints environments.
        "ps -p1o e",
        "ps -p1o eww",
        # A file from history is read past every path check.
        "git show HEAD:.env",
        "git -C {home}/site show HEAD:notes.md",
        "git log -p :notes.md",
        # A cd that fails leaves the shell where it was.
        "cd {home}/nowhere && cat notes.md",
        "cd {home}/site/notes.md && cat notes.md",
    ],
)
def test_review_findings_ask(policy, home, command):
    result = verdict(policy, home, command.replace("{home}", str(home)))
    assert not result.read_only, f"{command!r} was judged read-only: {result.reason}"


@pytest.mark.parametrize(
    "command",
    [
        "cd {home}/site && grep -rn hello catalog notes.md",
        "cd {home}/site && grep -r hello",
        "grep -rn x {home}/site/catalog",
        "grep -rA 3 -e hello {home}/site/catalog",
        "ps -eo pid,etime,cmd",
        "ps aux",
        "ps -p 1 -o pid,etime",
        "du -sh {home}/site/catalog",
        "cd {home}/site && du -d 1",
        "sort -n notes.md",
    ],
)
def test_review_fixes_keep_these_running_without_asking(policy, home, command):
    result = verdict(policy, home, command.replace("{home}", str(home)))
    assert result.read_only, f"{command!r} was refused: {result.reason}"


def test_an_unknown_directory_needs_a_cd_to_an_absolute_one(policy, home):
    assert not read_only.judge("cat notes.md", policy, None).read_only
    assert not read_only.judge("cd site && cat notes.md", policy, None).read_only
    assert read_only.judge(f"cd {home}/site && cat notes.md", policy, None).read_only
    assert read_only.judge("cd ~/site && cat notes.md", policy, None).read_only


@pytest.mark.parametrize(
    ("command", "moves"),
    [
        ("cd /tmp && ls", True),
        ("ls; pushd /x", True),
        ("source env.sh", True),
        (". ./env.sh", True),
        ("ls && . x", True),
        ("eval ls", True),
        ("'c'd /tmp", True),
        ("c\\d /tmp", True),
        ("alias c=cd", True),
        ("c /tmp", True),
        ("f() { cd /x; }", True),
        ("ls $HOME", True),
        ("ls\ncd /x", True),
        # An assignment in front of a command is not a program run by its path (homelabia#723).
        ("X=/a cd /tmp", True),
        ("X=/a Y=/b cd /tmp", True),
        ("X=1 Y=/b cd /tmp", True),
        ("CDPATH=/tmp cd x", True),
        ("CDPATH=/tmp:/srv cd x >/dev/null", True),
        ("X='/a' cd /tmp", True),
        ("X=/a", True),
        ("X+=/a cd /tmp", True),
        ("X=/a ls", True),
        ("ls; X=/a cd /tmp", True),
        ("X=/a eval ls", True),
        ("X=/a pushd /tmp", True),
        (">/dev/null cd /tmp", True),
        ("command cd /tmp", True),
        ("builtin cd /tmp", True),
        ("time cd /tmp", True),
        ("pushd /tmp", True),
        ("popd", True),
        ("{ cd /tmp; }", True),
        ("(cd /tmp)", True),
        ("eval 'cd /tmp'", True),
        ('"cd" /tmp', True),
        ("\\cd /tmp", True),
        ("timeout 5 cat /x 2>&1 | head", False),
        ("/usr/bin/stat /x", False),
        ("grep -rn x .", False),
        ("ls ./scripts", False),
        ("cat /etc/cd.conf", False),
        ("uv run /p/scripts/incident.py open --title x", False),
    ],
)
def test_what_can_move_the_shell(command, moves):
    assert read_only.changes_directory(command) is moves


def test_operands_leave_out_options_values_and_the_pattern():
    assert read_only.operands("grep", ["-rn", "-A", "3", "x", "a", "b"]) == ["a", "b"]
    assert not read_only.operands("grep", ["-rA3", "x"])
    assert read_only.operands("grep", ["-e", "x", "-e", "y", "a"]) == ["a"]
    assert read_only.operands("grep", ["--regexp=x", "a"]) == ["a"]
    # In -A1e the e is -A's value: TOKEN is the pattern, not a file, so grep -r searches where it runs.
    assert not read_only.operands("grep", ["-rA1e", "TOKEN"])
    assert not read_only.operands("du", ["-d", "1"])
    assert read_only.operands("ls", ["-R", "--", "-odd"]) == ["-odd"]


# --- the directory is unknown (homelabia#715) ---------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cat {home}/site/notes.md",
        "cat ~/site/notes.md",
        "cat -n {home}/site/notes.md | head -60",
        "cat {home}/site/none.md 2>/dev/null; ls {home}/site/catalog/",
        "ls -la {home}/site/",
        "ls {home}/site/*.md",
        "head -n 20 {home}/site/notes.md | sort -rn | uniq -c | wc -l",
        "tail -n5 {home}/site/notes.md",
        "sed -n '1,80p' {home}/site/notes.md",
        'grep -n "def close\\|phase" {home}/site/notes.md | head -80',
        "grep -rn hello {home}/site/catalog {home}/site/*.md | head -60",
        "grep -A 3 -e hello {home}/site/notes.md",
        "cat {home}/site/notes.md | grep web | tr a b",
        "du -sh {home}/site/catalog",
        "git -C {home}/site log --oneline -5",
        "date -u; date; echo ---; uptime; ps aux",
        "date +%F",
    ],
)
def test_full_paths_do_not_need_the_directory(policy, home, command):
    result = read_only.judge(command.replace("{home}", str(home)), policy, None)
    assert result.read_only, f"{command!r} was refused: {result.reason}"


@pytest.mark.parametrize(
    "command",
    [
        "cat 3",
        "cat -n 3",
        "cat ./notes.md",
        "cat -- -5",
        "cat *",
        "cat {home}/site/notes.md notes.md",
        "cat {home}/site/notes.md | cat - notes.md",
        "ls",
        "ls -la",
        "ls {home}/site; ls",
        "du",
        "du -sh",
        "du -X names {home}/site",
        "grep hello notes.md",
        "grep -r hello",
        "grep -d recurse hello",
        "grep -f names {home}/site/notes.md",
        "grep -fnames {home}/site/notes.md",
        "grep -nf names {home}/site/notes.md",
        "grep --file=names {home}/site/notes.md",
        "grep --fil names {home}/site/notes.md",
        "grep -r --exclude-from=names x {home}/site/catalog",
        "grep -e -A 3 {home}/site/notes.md",
        "sed -n 1p notes.md",
        "sed -n -e 1p {home}/site/notes.md notes.md",
        "sort --random-source=names -R {home}/site/notes.md",
        "diff {home}/site/notes.md notes.md",
        "diff --from-file=names {home}/site/notes.md",
        "diff -Xnames {home}/site {home}/site",
        "file notes.md",
        "date -f names",
        "date -fnames",
        "date -r names",
        "stat names",
        "head -n 5 5",
        "tail -c 3 -n 5 notes.md",
        "git log",
        "git -C site log",
        # A full path is still checked against the deny rules.
        "cat {home}/.ssh/id_ed25519",
        "cat ~/.ssh/id_ed25519",
        "cat {home}/site/innocent",
        "grep -r x {home}/leaky",
        "ls {home}/site/keys",
        "git -C {home}/leaky status",
        # And a change is still a change.
        "rm {home}/site/notes.md",
        "cat {home}/site/notes.md > {home}/site/x",
    ],
)
def test_an_unknown_directory_still_asks_for_anything_that_could_depend_on_it(policy, home, command):
    result = read_only.judge(command.replace("{home}", str(home)), policy, None)
    assert not result.read_only, f"{command!r} was allowed"


# The reads that a responder had to approve while closing drill catalog-206, as they were asked.
DRILL_PLUGIN = "/opt/sre-harness/plugin"
DRILL_HOME = "/var/lib/sre-harness/gateway"
DRILL_SITE = f"{DRILL_HOME}/example/site"


@pytest.mark.parametrize(
    "command",
    [
        f"ls {DRILL_PLUGIN}/skills/site-check/references/",
        f"cat {DRILL_SITE}/site.yaml",
        f"ls {DRILL_SITE}/procedures/",
        f"ls -la {DRILL_SITE}/",
        f"cat {DRILL_SITE}/procedures/README.md",
        f"cat {DRILL_SITE}/procedures/comms.md",
        f'grep -n "def cmd_close\\|def close\\|--services\\|phase" {DRILL_PLUGIN}/scripts/incident.py | head -80',
        f"cat {DRILL_SITE}/tiers.yaml",
        f"cat {DRILL_SITE}/procedures/review-pir.md",
        f"cat {DRILL_SITE}/audit/catalog-206.charts.md 2>/dev/null; ls {DRILL_SITE}/audit/",
        f"cat {DRILL_SITE}/audit/README.md",
        f'grep -rn "drill" {DRILL_PLUGIN}/CONTEXT.md {DRILL_PLUGIN}/docs/*.md | head -60',
        f"cat {DRILL_PLUGIN}/skills/start-incident/references/incident-record.md",
        f'grep -rn "drill" {DRILL_PLUGIN}/skills/ {DRILL_PLUGIN}/CONTEXT.md | head -60',
    ],
)
def test_the_reads_of_a_drill_close_out_run_without_asking(command):
    rules = tool_policy.Policy.from_rules(chat_policy.rules({}, SCRIPTS), home=Path(DRILL_HOME))
    result = read_only.judge(command, rules, None)
    assert result.read_only, result.reason


# --- options are read as the program reads them (homelabia#723) -----------------------------

# Every option of a listed program that names a file to read or write, a directory or a program: its short letter,
# its long name, and a flag that may stand before it in a cluster. From the --help of GNU coreutils, grep, diffutils,
# util-linux and file.
FILE_OPTIONS = [
    ("grep", "f", "file", "n"),
    ("grep", "", "exclude-from", "r"),
    ("du", "X", "exclude-from", "a"),
    ("du", "", "files0-from", "a"),
    ("wc", "", "files0-from", "l"),
    ("diff", "X", "exclude-from", "u"),
    ("diff", "", "from-file", "u"),
    ("diff", "", "to-file", "u"),
    ("date", "f", "file", "u"),
    ("date", "r", "reference", "u"),
    ("sort", "o", "output", "n"),
    ("sort", "T", "temporary-directory", "n"),
    ("sort", "", "compress-program", "n"),
    ("sort", "", "random-source", "n"),
    ("sort", "", "files0-from", "n"),
    ("file", "f", "files-from", "b"),
    ("file", "m", "magic-file", "b"),
    ("lsblk", "", "sysroot", "a"),
    ("git log", "O", "", "p"),
    ("git log", "", "output", "p"),
]


def spellings(program, short, long, flag, value):
    """Every way getopt takes one option with a value, after options that hide it from a careless reader."""
    forms = (
        [f"-{short}{value}", f"-{short} {value}", f"-{flag}{short}{value}", f"-{flag}{short} {value}"] if short else []
    )
    forms += (
        [f"--{long}={value}", f"--{long} {value}", f"--{long[:-1]}={value}", f"--{long[:-1]} {value}"] if long else []
    )
    yield from (f"{program} {form} notes.md" for form in forms)
    if program == "grep":
        yield from (f"grep -e -- {form} notes.md" for form in forms)


@pytest.mark.parametrize("cwd_known", [True, False])
@pytest.mark.parametrize(("program", "short", "long", "flag"), FILE_OPTIONS)
def test_a_protected_file_given_to_an_option_asks_in_every_spelling(  # noqa: PLR0913, PLR0917  pylint: disable=too-many-arguments,too-many-positional-arguments
    policy, home, program, short, long, flag, cwd_known
):
    for secret in (f"{home}/.ssh/id_ed25519", "~/.ssh/id_ed25519", f"{home}/leaky/.env"):
        for command in spellings(program, short, long, flag, secret):
            result = read_only.judge(command, policy, home / "site" if cwd_known else None)
            assert not result.read_only, command


@pytest.mark.parametrize(("program", "short", "long", "flag"), FILE_OPTIONS)
def test_an_option_that_names_a_file_is_listed_as_one_or_not_at_all(program, short, long, flag):
    if program not in read_only.GETOPT:
        return
    for command in spellings(program, short, long, flag, "/x"):
        try:
            call = read_only.getopt(program, command.split()[1:])
        except read_only.Refused:
            continue
        assert call.files == ["/x"], command


@pytest.mark.parametrize("program", sorted(read_only.GETOPT))
def test_an_option_that_is_not_listed_asks(policy, home, program):
    letters = read_only.GETOPT[program][0]
    names = {spec.split("=")[0] for spec in read_only.GETOPT[program][1].split()}
    unlisted = [c for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" if c not in letters]
    options = [f"-{c}" for c in unlisted if not (c.isdigit() and program in read_options.COUNTS)]
    options += [
        "--no-such-option",
        "--no-such-option=x",
        *(f"--{name[:-1]}" for name in names if name[:-1] not in names),
    ]
    for option in options:
        assert not passes(policy, home, f"{program} {option}"), option


def test_a_file_an_option_names_is_checked_and_may_be_read(policy, home):
    for command in ("grep -nfnotes.md notes.md", "grep -nf notes.md notes.md", "grep --file=notes.md notes.md"):
        assert passes(policy, home, command), command
    assert not read_only.judge(f"grep -nfnotes.md {home}/site/notes.md", policy, None).read_only


@pytest.mark.parametrize(
    "command",
    [
        # '--' is the value of the option before it, so the options after it still count.
        "cd {home} && grep -e -- -r",
        "cd {home} && ls -I -- -R",
        "cd {home}/leaky && grep -A 1 -e -- -r",
        # A glob is a second file, a format or an option by the time the program sees it.
        "uniq *",
        "uniq -c notes*",
        "date *",
        "echo *",
        "printf *",
        "printf % *",
        "ps *",
        # git: unlisted, abbreviated or clustered.
        "git log --outp=x",
        "git diff -pOnotes.md",
        "git log --stdin",
        "git log --show-signature",
        "git rev-parse --parseopt",
        "git status --no-such-option",
        # printf's formats: only text and conversions that print.
        "printf %n X",
        "printf 'a%n' X",
        "printf '%s%n' a X",
        "printf '%-5n' X",
        "printf '%.3n' X",
        "printf '%ln' X",
        "printf '%hhn' X",
        "printf '%*d' 3 1",
        "printf '%.*f' 3 1",
        "printf '%(%F)T' 1",
        "printf '%s %q%' x",
        "printf '%Z' x",
        "printf %",
        "printf",
        "printf -- '%n' X",
        "printf '%d' 'X=5'",
        "printf '%s %d' a 1 b X=5",
    ],
)
def test_what_an_option_or_a_format_can_hide_asks(policy, home, command):
    result = verdict(policy, home, command.replace("{home}", str(home)))
    assert not result.read_only, f"{command!r} was judged read-only: {result.reason}"


@pytest.mark.parametrize(
    "command",
    [
        "printf '%s\\n' x y z",
        "printf '%5d %-10s %.2f %%\\n' 1 2 3",
        "printf 'a b c'",
        "printf '%b %q %c %x %o %u %i %e %g' 1 2 3 4 5 6 7 8 9",
        "grep -rniE --include='*.yaml' -A3 -m 5 web catalog",
        "ls -lahtr --time-style=long-iso catalog",
        "sort -t: -k2,2n -r notes.md",
        "git log --oneline -n5 --since=yesterday --stat",
        "git -C {home}/site diff --name-only -U3",
        "cat --help",
        "tail -n +5 notes.md",
    ],
)
def test_ordinary_options_still_run(policy, home, command):
    result = verdict(policy, home, command.replace("{home}", str(home)))
    assert result.read_only, f"{command!r} asked: {result.reason}"


@pytest.fixture
def links(home):
    """Links that lead out of a tree, and a repository with a protected file above the folder asked about."""
    (home / "tree").mkdir()
    (home / "tree" / "keys").symlink_to(home / ".ssh")
    (home / "site" / "tree").symlink_to(home / "tree")
    (home / "empty").mkdir()
    (home / "repo" / ".git").mkdir(parents=True)
    (home / "repo" / "sub").mkdir()
    (home / "repo" / ".env").write_text("TOKEN=x\n", encoding="utf-8")
    return home


@pytest.mark.parametrize(
    "command",
    [
        # A glob anywhere but in a file's name, after a first character that no option has.
        "cat *",
        "cat ?otes.md",
        "cat *.md",
        "cat -- *.md",
        "cat -*",
        "cat [n]otes.md",
        "cat n[!x]tes.md",
        "cat n[^x]tes.md",
        "cat {home}/site/[[:alpha:]]otes.md",
        "cat {home}/site/n*[a]",
        "cat {home}/*/notes.md",
        "cat {home}/site/'n[o]'*",
        "head -n* {home}/site/notes.md",
        "head -n 5* {home}/site/notes.md",
        "grep x* {home}/site/notes.md",
        "grep -e x* {home}/site/notes.md",
        "grep -f n* {home}/site/notes.md",
        "grep -fn* {home}/site/notes.md",
        "grep --file=n* {home}/site/notes.md",
        "grep --include=*.md -r x {home}/site",
        "grep -m 1* x {home}/site/notes.md",
        "sort -k 1* {home}/site/notes.md",
        "tr a* b",
        "id r*",
        "df {home}/site/n*",
        "sed -n 1p {home}/site/n*",
        "git -C {home}/site log n*",
        "git -C {home}/sit* log",
        "systemctl status w*",
        "cd {home}/sit* && ls",
        # A glob that could match something protected, whether or not it is there now.
        "ls {home}/*",
        "ls ~/.s*",
        "ls ~/.?sh",
        "cat ~/.net*",
        "cat {home}/.config/gh*",
        "cat {home}/site/n*",
        "cat {home}/site/*.e?v",
        "cat {home}/site/.e*",
        "cat {home}/site/x*V",
        "cat /run/sec*",
        "cat /pro*",
        "cat ~/.vault_pass_o*",
        # What it matches now, through a link.
        "cat {home}/site/innocen?",
        # Links inside a tree.
        "diff {home}/tree {home}/empty",
        "diff -r {home}/tree {home}/empty",
        "diff {home}/tre? {home}/empt?",
        "diff {home}/tree {home}/empt?",
        # A search by glob asks if the folder it is in holds something protected.
        "grep x {home}/leaky/read*",
        "du {home}/leaky/read*",
        "cat {home}/site/catalog/services/**.yaml",
        "diff {home}/tree/keys {home}/empty",
        "diff --from-file={home}/tree {home}/empty",
        "diff --to-file={home}/tree {home}/empty",
        "diff --to-file {home}/tree {home}/empty",
        "diff {home}/site/notes.md {home}/empty",
        "grep -R TOKEN {home}/tree",
        "grep -nR TOKEN {home}/tree",
        "grep --dereference-recursive TOKEN {home}/tree",
        "du -L {home}/tree",
        "ls -RL {home}/tree",
        # git reads the whole repository, from any folder of it.
        "git -C {home}/repo/sub diff",
        "git -C {home}/repo/sub log",
        "cd {home}/repo/sub && git diff",
        # A home the shell does not expand, and a '..' it may read another way.
        "cd '~/site'; cat notes.md",
        "cd '~' && ls",
        "cat '~/site/notes.md'",
        'cat "~/site/notes.md"',
        "grep --file=~/site/notes.md x notes.md",
        "grep -f~/site/notes.md notes.md",
        "cd {home}/site/tree/.. && ls",
        "cd .. && ls",
        # The environment of a process.
        "ps -o environ",
        "ps -o pid,environ -p 1",
        "ps -eopid,environ",
        "ps --format=environ",
        "ps -o ENVIRON:200",
    ],
)
def test_what_the_shell_or_a_link_can_change_asks(policy, links, command):
    for cwd in (links / "site", None):
        result = read_only.judge(command.replace("{home}", str(links)), policy, cwd)
        assert not result.read_only, f"{command!r} was judged read-only: {result.reason}"


def test_a_folder_that_cannot_be_entered_is_no_place_to_judge_from(policy, home, monkeypatch):
    assert passes(policy, home, f"cd {home}/site; cat notes.md")
    monkeypatch.setattr(read_only.os, "access", lambda *_args: False)
    assert not passes(policy, home, f"cd {home}/site; cat notes.md")


@pytest.mark.parametrize("command", ["cat {d}/*.yaml", "grep -rn x ~/site/catalog/services/d?.yaml", "ls {d}/web.*l"])
def test_a_glob_for_files_that_cannot_be_protected_runs(policy, home, command):
    line = command.replace("{d}", f"{home}/site/catalog/services")
    for cwd in (home / "site", None):
        result = read_only.judge(line, policy, cwd)
        assert result.read_only, result.reason
    assert passes(policy, home, "cat catalog/services/*.yaml") and passes(policy, home, "cat ./*.md")
    assert not read_only.judge("cat catalog/services/*.yaml", policy, None).read_only


@pytest.mark.parametrize(
    ("one", "other", "meet"),
    [
        ("*.env", "*", True),
        ("*.env", "*.yaml", False),
        ("*.env", "a*v", True),
        ("*.env", "*.e", False),
        (".env", ".en?", True),
        (".env", "?.env", False),
        ("a*b*c", "*x*", True),
        ("a?c", "abc", True),
        ("", "*", True),
        ("", "?", False),
        ("abc", "ab", False),
    ],
)
def test_two_patterns_overlap_when_a_name_fits_both(one, other, meet):
    for first, second in ((one, other), (other, one)):
        assert read_only._overlap(first, second) is meet  # pylint: disable=protected-access


@pytest.mark.parametrize("cwd", ["site", None])
@pytest.mark.parametrize("program", sorted(read_only.GETOPT))
def test_a_value_that_looks_like_an_option_is_still_a_value(policy, home, program, cwd):
    """An option's next word is its value even if it is '-d' or '--date', so the word after that is judged anew."""
    letters, longs = read_only.GETOPT[program]
    takes = [(f"-{a}", mark) for a, mark in zip(letters, letters[1:], strict=False) if mark in ":@"]
    takes += [(f"--{spec.split('=')[0]}", spec.partition("=")[2] or ":") for spec in longs.split() if "=" in spec]
    for option, mark in takes:
        for value in {name for name, _mark in takes} | {"--"}:
            call = read_only.getopt(program, [option, value])
            assert (call.files, call.values) == (([value], []) if mark == "@" else ([], [value])), (option, value)
            for name in (n for n, m in takes if m == "@"):
                joined = f"{name}=" if name.startswith("--") else name
                command = f"{program} {option} {value} {joined}"
                protected = f"{command}{home}/leaky/.env"
                assert not read_only.judge(protected, policy, home / cwd if cwd else None).read_only, protected
                assert not read_only.judge(f"{command}Q.txt", policy, None).read_only, command


@pytest.mark.parametrize(
    "command",
    [
        "date -f -d",
        "date -r --date",
        "date --file -d -r Q.txt",
        "date --reference -d --file=Q.txt",
        "date -d -d -fQ.txt",
        "date -d -d -f Q.txt",
        "diff -X -u /a /b",
        "grep -f -e /a",
        "du -X -a /a",
    ],
)
def test_an_option_file_asks_when_the_directory_is_unknown(policy, command):
    assert not read_only.judge(command, policy, None).read_only
