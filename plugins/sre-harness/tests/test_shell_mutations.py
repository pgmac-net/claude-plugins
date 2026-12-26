"""Mutation detection per simple command, and approval pairing (claude-plugins#32)."""

from __future__ import annotations

import json
import time

import audit
import pytest
import shell_mutations

SCRIPTS = audit.SCRIPTS_DIR
PATCH = 'kubectl --context main -n shop patch deployment app-x --type merge -p \'{"spec":{"replicas":2}}\''
PATCH_AS_APPROVED = 'kubectl --context main -n shop patch deployment app-x --type merge -p {"spec":{"replicas":2}}'
DELETE = "kubectl --context main -n shop delete pod app-x-0"


class TestClassification:
    @pytest.mark.parametrize(
        "command",
        [
            "kubectl get pods -n shop\nkubectl delete pod app-x-0 -n shop",
            "ssh host-a 'mount -t nfs | while read m; do r=$(timeout 6 sudo -n stat \"$m\"); done; sudo umount /mnt/x'",
            "ssh -o ConnectTimeout=8 host-a 'sudo -n systemctl restart app-x'",
            "kubectl exec app-x-0 -n shop -- sh -c 'rm -rf /cache/*'",
            "docker exec app-x rm -f /data/lock",
            "sudo timeout 30 nohup reboot",
            "bash <<EOF\nkubectl delete ns shop\nEOF",
            "ssh host-a <<'EOF'\nsudo systemctl stop app-x\nEOF",
            "cat > /tmp/notes.md <<EOF\n$(kubectl delete pod app-x-0)\nEOF",
            'echo "$(kubectl delete pod app-x-0)"',
            "echo `kubectl delete pod app-x-0`",
            "diff <(kubectl get cm a) <(kubectl delete cm b)",
            "find /var/tmp -name '*.lock' -exec rm {} \\;",
            "ls | xargs -I{} rm {}",
            "watch -n 5 'kubectl delete pod app-x-0'",
            "env FOO=1 sudo -u app systemctl try-restart app-x",
            "dd if=/dev/zero of=/dev/sdz bs=1M count=1",
            "mount -t nfs -o ro host-a:/export /mnt/x",
            "mount -a",
            "microk8s kubectl delete pod app-x-0",
            "uv pip install requests",
            "python3 -c 'import os' && rm -rf /var/lib/app",
            "VAR=1 rm -rf /var/lib/app",
            "if true; then kubectl delete pod app-x-0; fi",
            "kubectl -n shop rollout restart deployment/app-x && kubectl -n shop rollout status deployment/app-x",
            "git -C /srv/repo push origin main",
            # The API commit that replaces git push (homelabia#623): a write, so it needs an approval.
            f"uv run {SCRIPTS}/gh_commit.py --repo o/r --branch pir/x --message m doc.md",
            f"uv run --with pyyaml {SCRIPTS}/gh_commit.py --repo o/r --branch pir/x --message m doc.md",
            f"python3 {SCRIPTS}/gh_commit.py --repo o/r --branch pir/x --message m doc.md",
            # An option the classifier does not model must not hide the script (an unknown value-taking flag).
            f"uv run -w pyyaml {SCRIPTS}/gh_commit.py --repo o/r --branch pir/x --message m doc.md",
            f"uv run --env-file /dev/null --with-requirements r.txt {SCRIPTS}/gh_commit.py --repo o/r",
            f"python3 -X dev -W ignore {SCRIPTS}/gh_commit.py --repo o/r",
            "sed -Ei 's/a/b/' /etc/app.conf",
            "C1='kubectl -n shop delete pod app-x-0'\n$C1",
            "export C1='kubectl -n shop delete pod app-x-0'; ${C1}",
            "$UNKNOWN -rf /var/lib/app",
            "ssh host-a -- sudo reboot",
            "bash -o pipefail -c 'kubectl delete pod app-x-0 | tee /tmp/log'",
            "eval rm -rf /var/lib/app",
            "sudo -s <<EOF\nsystemctl stop app-x\nEOF",
            'x=\'rm -rf /var/lib/app\'\necho "$(kubectl exec app-x-0 -- sh -c "$x")"',
        ],
    )
    def test_mutations_inside_lines_carriers_and_substitutions_are_seen(self, command):
        assert audit.is_mutation(command), command

    @pytest.mark.parametrize(
        "command",
        [
            "git push -u origin docs/pir-app-oom-kill 2>&1 | tail -3".replace("git push -u", "git show --stat"),
            "git worktree add .wt/pir-app-oom-kill -b docs/pir-app-oom-kill origin/main",
            "gh pr create --head docs/pir-app-oom-kill --title 'pir: app OOM kill and stale mounts'",
            "C1='kubectl -n shop patch deployment app-x -p {}'\nC2='kubectl -n shop delete pod app-x-0'",
            "mount -t nfs,nfs4 | awk '{print $1}'",
            "for p in $(ls /proc); do dd if=/proc/$p/fd/0 bs=1 count=0 2>&1 | grep -qi stale; done",
            "docker exec app-x sh -c 'ls /opt && /opt/check --port 30000'",
            "kubectl exec app-x-0 -n shop -- sh -c 'cat /proc/1/status'",
            "uv run scripts/timeline.py add --type action --text 'person restarted NFS on host-a; the mount is back'",
            "grep -n -E 'invoked oom-killer|Killed process' /var/log/kern.log",
            "cat > /tmp/body.md <<'EOF'\nrm -rf / and kubectl delete ns shop are words here\nEOF",
            "git commit -q -F - <<'EOF'\ndocs: app OOM kill\n\nkill, mount and reboot are prose\nEOF",
            "kubectl wait sts/app-x --for=jsonpath='{.spec.replicas}'=1 --timeout=60s",
            "kubectl get application app-x -o custom-columns=N:.metadata.name,SH:.spec.syncPolicy.automated.selfHeal",
            "true # kubectl delete ns shop",
            "echo $((3 + 4))",
            "command -v rm",
            'p=\'ls /proc\'\necho "$(kubectl exec app-x-0 -- sh -c "$p")"',
            'for p in a b; do echo "$p OPEN" || echo "$p refused"; done',
            'awk "{print \\$1\\" \\"\\$3}" /proc/mounts',
        ],
    )
    def test_prose_data_and_read_only_forms_are_not(self, command):
        assert not audit.is_mutation(command), command

    def test_an_argument_a_program_could_run_is_still_judged(self):
        assert audit.is_mutation("uv run scripts/audit.py record --kind note --text 'rm -rf x'")
        assert audit.is_mutation("some-tool --do 'kubectl delete ns shop'")

    def test_nested_text_that_does_not_parse_is_judged_where_a_command_could_start(self):
        assert audit.is_mutation('some-tool --text "it\'s broken; reboot"')
        assert not audit.is_mutation("some-tool --text \"it's the runbook's reboot step\"")

    def test_an_unparsable_line_falls_back_to_its_whole_text(self):
        assert audit.is_mutation("echo 'unterminated; kill")


# Each runs a shell that reads its commands from stdin, somewhere inside what it carries (homelabia#736).
CARRIED_STDIN_SHELLS = [
    "ssh host-a bash -s",
    "ssh host-a 'sudo -n bash -s'",
    "ssh host-a 'sh -c \"bash -s\"'",
    "ssh host-a 'cd /srv; bash -s'",
    "bash -c 'bash -s'",
    "eval bash",
    "watch bash",
    "env -S 'bash -s'",
    "docker exec -i app-x sh",
    "ssh host-a docker exec -i app-x sh",
    "kubectl exec -i app-x-0 -n shop -- bash",
    "microk8s kubectl exec -i app-x-0 -- sh -c 'bash -s'",
    # Arguments after -s are the script's, not a script file.
    "bash -s arg",
    "bash -es -- arg",
    "ssh host-a 'sudo bash -s -- arg'",
    "ssh host-a bash /dev/stdin arg",
    "bash -s -- -c arg",
    "bash -- /dev/stdin",
    "bash --rcfile /srv/rc",
    # An option in a cluster can take the next word as its value.
    "ssh host-a 'sudo bash -euo pipefail -s'",
    "bash -euo pipefail",
    "docker exec -i --detach-keys ctrl-x app-x sh",
    "docker exec -iu root app-x sh",
    "docker compose exec -Tu root app-x sh",
    "ssh -To BatchMode=yes host-a",
    "docker-compose -H tcp://host-a exec -T app-x sh",
    "docker compose exec -T app-x sh",
    "docker compose -f /srv/app.yml --profile web exec -T -u app app-x bash -s",
    "docker-compose -p shop exec -T app-x sh",
    "ssh host-a 'cd /srv && docker compose exec -T app-x sh'",
]


class TestHeredocToACarriedShell:
    @pytest.mark.parametrize("carrier", CARRIED_STDIN_SHELLS)
    def test_a_change_in_the_script_is_seen(self, carrier):
        assert audit.is_mutation(f"{carrier} <<'EOF'\ndate -u\numount /mnt/x\nEOF")

    @pytest.mark.parametrize("carrier", CARRIED_STDIN_SHELLS)
    def test_a_script_that_only_reads_is_not_a_change(self, carrier):
        assert not audit.is_mutation(f"{carrier} <<'EOF'\ndf -h\ngrep nfs /proc/mounts\nEOF")

    @pytest.mark.parametrize(
        "command",
        [
            "ssh host-a cat",
            "ssh host-a 'cat > /tmp/notes'",
            "ssh host-a 'bash /opt/check.sh'",
            "ssh host-a \"bash -c 'cat'\"",
            "kubectl exec -i app-x-0 -- cat",
            "docker exec -i app-x cat",
            "docker compose exec -T app-x cat",
            "bash /opt/check.sh -s",
            "bash -euo pipefail /opt/check.sh",
            "bash -- /opt/check.sh -s",
            "some-tool --do 'bash -s'",
        ],
    )
    def test_a_heredoc_to_anything_else_stays_data(self, command):
        assert not audit.is_mutation(f"{command} <<'EOF'\numount /mnt/x\nEOF")

    @pytest.mark.parametrize(
        "options", ["-c", "-lc", "-euo pipefail -c", "-ceuo pipefail", "-c -e", "-c --", "+e -c", "-oerrexit -c"]
    )
    def test_the_script_given_to_c_is_judged_whatever_options_surround_it(self, options):
        assert audit.is_mutation(f"bash {options} 'umount /mnt/x'")
        assert not audit.is_mutation(f"bash {options} 'df -h' umount")

    @pytest.mark.parametrize("options", ["-coerrexit", "-oerrexit -c", "-onoclobber -c", "-euo pipefail -c"])
    def test_an_option_name_attached_to_o_is_its_value_in_zsh(self, options):
        assert audit.is_mutation(f"zsh {options} 'umount /mnt/x'")


class TestGroupedOptions:
    """A value-taking option may end a group (-itu root) or hold its value (-uroot) (homelabia#738)."""

    @pytest.mark.parametrize(
        "command",
        [
            "docker exec -itu root app-x rm -f /data/lock",
            "docker exec -uroot app-x rm -f /data/lock",
            "docker exec -it app-x rm -f /data/lock",
            "ssh host-a docker exec -itu root app-x rm -f /data/lock",
            "sudo -nu app rm -f /data/lock",
            "sudo -nuapp rm -f /data/lock",
            "ls | xargs -0I {} rm {}",
            # These take a value only when it is attached, so the next word is the command.
            "ls | xargs -i rm {}",
            "ls | xargs -ri rm {}",
            "watch -d kubectl delete pod app-x-0",
            "nsenter -t 1 -r umount /mnt/x",
        ],
    )
    def test_the_command_after_them_is_judged(self, command):
        assert audit.is_mutation(command)

    @pytest.mark.parametrize(
        "command", ["docker exec -itu root app-x ls rm", "sudo -nu app ls rm", "ssh -To BatchMode=yes host-a df -h"]
    )
    def test_a_command_that_only_reads_is_not_a_change(self, command):
        assert not audit.is_mutation(command)


# Ways to write each program's options, which must never hide the command after them (homelabia#739).
OPTION_SPELLINGS = {
    "docker exec {} app-x": ["-i=false", "-t=false", "-it=true", "-u=root", "-iuroot", "-itu root", "-w /srv", "-we"],
    "docker compose exec {} app-x": ["-T=false", "-t=false", "-Tu root", "-Turoot", "--index 2", "--index=2"],
    "nsenter {}": [
        "-n/proc/1/ns/net",
        "-m/proc/1/ns/mnt",
        "-t 1 -n",
        "-t1 -m",
        "-at 1",
        "-t 1 -m -u -i -n -p",
        "-nnet",
        "-r/srv/root -w/srv/root",
        "--target 1 --net=/proc/1/ns/net",
        "-S 0 -G 0",
    ],
    "sudo {}": ["-n", "-nu app", "-nuapp", "-u app -g app", "-Hu app", "--user=app", "--user app", "-n --"],
    "ls | xargs {}": [
        "-0",
        "-r",
        "-0r",
        "-n1",
        "-n 1",
        "-0n 1",
        "-I{}",
        "-0I {}",
        "-i",
        "-i{}",
        "-is",
        "-l",
        "-l1",
        "-P 4",
    ],
    "timeout {} 5": ["-k 5", "-k5", "-s KILL", "-sKILL", "--signal=KILL", "--foreground"],
    "nice {}": ["-n 5", "-n5", "--adjustment=5"],
    "ionice {}": ["-c 2 -n 7", "-c2 -n7", "-tc 2"],
    "env {}": ["-i", "-u NAME", "-iu NAME", "-uNAME", "A=1"],
    "stdbuf {}": ["-oL", "-o L", "-oL -eL"],
    "flock {} /run/x.lock": ["-n", "-w 5", "-nE 3", "-xw 5"],
    "watch {}": ["-d", "-n 5", "-n5", "-dn 5", "-d=permanent", "-x"],
    "ssh {} host-a": ["-T", "-To BatchMode=yes", "-oBatchMode=yes", "-p 22", "-p22", "-tt", "-i /srv/key"],
}


@pytest.mark.parametrize(
    ("carrier", "options"),
    [(carrier, options) for carrier, spellings in OPTION_SPELLINGS.items() for options in spellings],
)
def test_the_command_after_the_options_is_judged(carrier, options):
    changes = shell_mutations.changes(f"{carrier.format(options)} umount /mnt/x")
    assert [hit for _argv, hit in changes] == [("umount", "/mnt/x")]
    assert not audit.is_mutation(f"{carrier.format(options)} df umount")


class TestContainerVerbs:
    @pytest.mark.parametrize("verb", sorted(shell_mutations.DOCKER_VERBS))
    def test_docker(self, verb):
        assert audit.is_mutation(f"docker {verb} app-x")
        assert audit.is_mutation(f"docker {verb} 'app-x"), "a line that does not parse"

    @pytest.mark.parametrize("verb", sorted(shell_mutations.COMPOSE_VERBS))
    @pytest.mark.parametrize("compose", ["docker compose", "docker-compose"])
    def test_compose(self, compose, verb):
        assert audit.is_mutation(f"{compose} {verb} app-x")
        assert audit.is_mutation(f"{compose} {verb} 'app-x"), "a line that does not parse"

    def test_pausing_and_creating_are_changes(self):
        assert {"pause", "unpause", "create"} <= shell_mutations.DOCKER_VERBS


class TestCompose:
    @pytest.mark.parametrize("compose", ["docker compose", "docker-compose", "docker compose -f /srv/app.yml"])
    def test_what_exec_runs_is_judged(self, compose):
        assert audit.is_mutation(f"{compose} exec app-x rm -f /data/lock")
        assert audit.is_mutation(f"{compose} exec -T app-x sh -c 'rm -f /data/lock'")
        assert not audit.is_mutation(f"{compose} exec app-x ls /data")

    @pytest.mark.parametrize("compose", ["docker compose", "docker-compose"])
    def test_its_own_changes_are_still_seen(self, compose):
        assert audit.is_mutation(f"{compose} -f /srv/app.yml up -d")
        assert audit.is_mutation(f"{compose} run --rm app-x true")
        assert audit.is_mutation(f"{compose} exec app-x supervisorctl restart web")
        assert audit.is_mutation(f"{compose} kill app-x")
        assert audit.is_mutation(f"{compose} pause")
        assert not audit.is_mutation(f"{compose} ps")

    @pytest.mark.parametrize("option", ["-H tcp://host-a", "--tlscacert /srv/ca.pem", "--unknown value"])
    def test_an_option_before_exec_does_not_hide_what_it_runs(self, option):
        assert audit.is_mutation(f"docker-compose {option} exec app-x sh -c 'rm -f /data/lock'")
        assert audit.is_mutation(f"docker compose {option} exec app-x rm -f /data/lock")

    def test_a_change_exec_runs_is_listed_once(self):
        hits = [hit for _argv, hit in shell_mutations.changes("docker compose exec app-x systemctl restart web")]
        assert hits == [("systemctl", "restart", "web")]


# Shells that read their commands from stdin, here from a pipe or a redirect (homelabia#737).
FED_SHELLS = [
    "bash",
    "sudo bash -s",
    "ssh host-a",
    "ssh host-a 'sudo -n bash -s'",
    "docker exec -i app-x sh",
    "docker compose exec -T app-x sh",
    "kubectl exec -i app-x-0 -- bash",
    "source /dev/stdin",
]
UMOUNT = ("umount", "/mnt/x")


def changes(command: str) -> list[tuple[str, ...]]:
    return [hit for _argv, hit in shell_mutations.changes(command)]


class TestFedShells:
    @pytest.mark.parametrize("shell", FED_SHELLS)
    @pytest.mark.parametrize(
        "source",
        [
            "echo umount /mnt/x | {}",
            "echo 'umount /mnt/x' | {}",
            "echo -e 'date\\numount /mnt/x' | {}",
            "/bin/echo umount /mnt/x |& {}",
            "printf 'umount /mnt/x\\n' | {}",
            "printf '%s\\n' 'date -u' 'umount /mnt/x' | {}",
            "printf -- 'umount %s\\n' /mnt/x | {}",
            "cat <<'EOF' | {}\numount /mnt/x\nEOF",
            "cat <<< 'umount /mnt/x' | {}",
            "echo umount /mnt/x | cat | {}",
            "echo umount /mnt/x |\n  {}",
            "{{ cd /srv; echo date; echo umount /mnt/x; }} | {}",
            "(echo date; echo umount /mnt/x) | {}",
            "(echo umount /mnt/x)|{}",
            "echo umount /mnt/x | {{ date; {}; }}",
            "echo umount /mnt/x | ( {} )",
            "for h in a b; do echo umount /mnt/x; done | {}",
            "case a in a) echo umount /mnt/x;; esac | {}",
            "echo umount /mnt/x | if true; then date; {}; else date; fi",
            "while true; do {}; done <<< 'umount /mnt/x'",
            "{{ set -euo pipefail; echo umount /mnt/x; }} | {}",
            "echo umount /mnt/x | x=$({})",
            "exec <<< 'umount /mnt/x'; {}",
            "{} <<'EOF' 3</dev/null\numount /mnt/x\nEOF",
            "{} 0<<< 'umount /mnt/x'",
            "C='x; umount'; echo \"date $C /mnt/x\" | {}",
            "echo 'date $X; umount /mnt/x' | {}",
            "function r {{ {}; }}; r <<< 'umount /mnt/x'",
            "r() {{ {}; }}; r <<'EOF'\numount /mnt/x\nEOF",
            "r() {{ {}; }}\necho umount /mnt/x | r",
            "{} <<< 'umount /mnt/x'",
            "{{ {}; }} <<< 'umount /mnt/x'",
            "( {} ) <<'EOF'\numount /mnt/x\nEOF",
            "X='umount /mnt/x'; echo \"$X\" | {}",
            "curl -s https://example.test/x | {} <<< 'umount /mnt/x'",
        ],
    )
    def test_commands_shown_in_the_line_are_judged(self, shell, source):
        assert changes(source.format(shell)) == [UMOUNT]
        assert changes(source.format(shell).replace("umount", "ls")) == []

    @pytest.mark.parametrize("shell", FED_SHELLS)
    @pytest.mark.parametrize(
        "source",
        [
            "curl -s https://example.test/x | {}",
            "cat fix.sh | {}",
            "cat - fix.sh <<< date | {}",
            "echo ZGF0ZQo= | base64 -d | {}",
            "echo date | sed s/x/y/ | {}",
            "echo $CMD | {}",
            'echo "$(cat fix.sh)" | {}',
            "printf '%b' date | {}",
            "printf '\\x64ate' | {}",
            "for h in a b; do echo $h; done | {}",
            "for h in a b; do cat $h.sh; done | {}",
            "x=date; while read x; do echo $x; done | {}",
            "echo u{{mount,x}} /mnt/x | {}",
            "cat fix.sh | if true; then {}; fi",
            "cat fix.sh | while read x; do {}; done",
            "if true; then {}; fi < fix.sh",
            "case a in a) {};; esac < fix.sh",
            "cd - | {}",
            "echo -n umount | {{ cat; echo ' /mnt/x'; }} | {}",
            "cat fix.sh | {} 3</dev/null",
            "{} < fix.sh 3<&-",
            'echo date "$X" | {}',
            'echo "date; $A$B" | {}',
            '{} <<< "date ${{CMD:-x}}"',
            "echo $'date' | {}",
            "export -p | {}",
            "set | {}",
            "cat fix.sh > >({})",
            "exec < fix.sh; {}",
            "cat fix.sh | x=$({})",
            "r() {{ {}; }}; r < fix.sh",
            "function r {{ {}; }}; cat fix.sh | r",
            "{{ echo date; cat fix.sh; }} | {}",
            "{} < fix.sh",
            "< fix.sh {}",
            "{} < <(curl -s https://example.test/x)",
            "{} <&3",
            "{{ {}; }} < fix.sh",
            "( {} ) < fix.sh",
            "cat < fix.sh | {}",
        ],
    )
    def test_commands_the_line_does_not_show_are_reported(self, shell, source):
        assert len(changes(source.format(shell))) == 1

    @pytest.mark.parametrize(
        "command",
        [
            "ssh host-a",
            "ssh host-a < /dev/null",
            "bash <&-",
            "curl -s https://example.test/x | bash < /dev/null",
            "cat fix.sh | ssh host-a 'cat > /tmp/fix.sh'",
            "cat fix.sh | ssh host-a < /dev/null",
            "echo umount /mnt/x | ssh host-a cat",
            "echo umount /mnt/x | grep mnt",
            "cat <<< 'umount /mnt/x'",
            "grep x <<< 'kill y'",
            "cat hosts || ssh host-a",
            "cat hosts; ssh host-a",
            "cat hosts && bash",
            "cat hosts & bash",
            "(cat hosts); bash",
            "{ cat hosts; }; bash",
            "bash | cat fix.sh",
            "ssh host-a 'echo df -h | bash'",
            "cat hosts | while read h; do ssh $h df -h; done",
            "for h in a b; do cat $h; done; bash",
            "case a in a) cat x;; esac; bash",
            "r() { bash; }; cat x; r",
            "r() { cat; }; r < fix.sh",
            "cat x > >(grep y)",
            "exec 2> x; bash",
            "bash 3< fix.sh",
            "bash 3<<'EOF'\numount /mnt/x\nEOF",
            "echo 'echo $HOME' | bash",
            "x=$(bash)",
        ],
    )
    def test_a_shell_fed_nothing_and_data_for_other_programs_are_not_changes(self, command):
        assert not audit.is_mutation(command)

    def test_a_carried_line_follows_the_same_rules(self):
        assert changes("ssh host-a 'echo umount /mnt/x | sudo bash'") == [UMOUNT]
        assert changes("ssh host-a 'cat | bash' <<'EOF'\numount /mnt/x\nEOF") == [UMOUNT]
        assert changes("ssh host-a 'curl -s https://example.test/x | bash'") == [
            ("curl", "-s", "https://example.test/x", "|", "bash")
        ]
        # The inner shell has its own input, so the heredoc is not its commands.
        assert changes("ssh host-a 'echo date | bash' <<'EOF'\numount /mnt/x\nEOF") == []

    def test_the_report_shows_the_pipeline_or_the_redirect(self):
        assert changes("date; cat fix.sh | tr a b | ssh host-a; date") == [
            ("cat", "fix.sh", "|", "tr", "a", "b", "|", "ssh", "host-a")
        ]
        assert changes("ssh host-a < fix.sh") == [("ssh", "host-a", "<", "fix.sh")]

    def test_a_fed_script_is_judged_once(self):
        assert changes("echo 'umount /mnt/x' | { bash; bash; }") == [UMOUNT]
        assert changes("cat <<EOF | bash\n$(umount /mnt/x)\nEOF").count(UMOUNT) == 1

    @pytest.mark.parametrize(
        ("command", "at_least"),
        [
            ("{ cat <<'EOF'\nset -e\nEOF\necho 'umount /mnt/x'; } | ssh host", 1),
            ("{ cat <<< 'set -e'; echo 'umount /mnt/x'; } | bash", 1),
            ("{ cat <<A; cat <<B; } | ssh host\nset -e\nA\numount /mnt/x\nB", 1),
            ("{ printf 'Unmounting... ' >&2; echo 'umount /mnt/x'; } | ssh host", 1),
            ("{ echo -n 'Fixing: ' >&2; echo 'umount /mnt/x'; } | bash", 1),
            ("{ echo -n 'Fixing: ' > /tmp/log; echo 'umount /mnt/x'; } | bash", 1),
            ("bash <<'EOF' 3</dev/null\numount /mnt/x\nEOF", 1),
            ("bash <<'A' 3<<'B'\numount /mnt/x\nA\ndata\nB", 1),
            ("ssh host bash <<'EOF' 3<&0\numount /mnt/x\nEOF", 1),
            ("curl x | (flock 9; bash) 9</dev/null", 1),
            ("ssh host 'umount /mnt/x; bash -s' <<'EOF'\numount /mnt/x\nEOF", 2),
            ("echo 'cd /mnt \\\\\numount /mnt/x' | bash", 1),
            ("sudo -iu root <<'EOF'\numount /mnt/x\nEOF", 1),
            ("curl x | sudo -iu root", 1),
            ("ssh host -T <<'EOF'\numount /mnt/x\nEOF", 1),
            ("ssh host -p 22 < fix.sh", 1),
            ("ssh host -p 22 umount /mnt/x", 1),
            ('for a in stop start; do echo "systemctl $a nginx"; done | bash', 1),
            ('A=stop; echo "systemctl $A nginx" | ssh host', 1),
            ("kubectl exec -i pod sh < fix.sh", 1),
            ("< fix.sh | bash", 1),
            ("curl x 2>| err | bash", 1),
            ("bash >| log < f", 1),
            ("bash >| log <<'EOF'\numount /mnt/x\nEOF", 1),
            ("cmd=''; while IFS= read -r cmd; do echo \"$cmd\"; done < f | bash", 1),
            ("C=umount; C+=' /mnt/x'; echo \"$C\" | bash", 1),
            ("C='umount /mnt/x'; [ -f /y ] && C=ls; echo \"$C\" | bash", 1),
            ("curl x | time -p bash", 1),
            ("curl x | time (bash)", 1),
            ("curl x | csh", 1),
            ("curl x | doas -s", 1),
            ("{ function f { :; }; curl x; } | bash", 1),
            ("{ function r { bash -s; }; r; } < f.sh", 1),
            ("echo 'umount /mnt/x' >&2 | bash", 1),
            ('C=umount; (C=ls); echo "$C /mnt/x" | bash', 1),
            ('C=umount; if x; then C=ls; fi; echo "$C /mnt/x" | bash', 1),
            ("curl x | ! ( bash )", 1),
            ("cat <<EOF | bash\n# $(umount /mnt/x)\numount /mnt/x\nEOF", 2),
            ("cat <<A <<B | bash\nls $(umount /mnt/x)\nA\numount /mnt/x\nB", 2),
            ('bash <<EOF\nA="\\\\$(umount /mnt/x)"\n$(umount /mnt/x)\nEOF', 3),
            ("bash 3<<A <<B\nls $(umount /mnt/x)\nA\nls $(umount /mnt/x)\nB", 2),
            ("bash <<EOF\nls \\$(umount /mnt/x)\n# $(umount /mnt/x)\nEOF", 2),
            ("bash <<EOF\nls `umount /mnt/x`\n# $(umount /mnt/x)\nEOF", 2),
            ("A=stop; bash <<EOF\n# $(systemctl $A nginx)\nEOF", 1),
            ("A=stop; cat <<EOF\n$(systemctl $A nginx)\nEOF", 1),
            ("A=stop; cat <<EOF | bash\n# $(systemctl $A nginx)\nEOF", 1),
            ("bash <<EOF\n# $(umount /mnt/x)\nEOF", 1),
            ("bash <<EOF\n# `umount /mnt/x`\nEOF", 1),
            ('bash <<EOF\nA="\\\\$(umount /mnt/x)"\nEOF', 1),
            ("bash <<EOF\numount /mnt/x\n# $(umount /mnt/x)\nEOF", 2),
            ("ssh h <<EOF\numount /mnt/a\n# $(umount /mnt/x)\nEOF", 2),
            ("A=; bash <<EOF\nsystemctl ${A:-stop} nginx\nEOF", 1),
            ("A=STOP; bash <<EOF\nsystemctl ${A,,} nginx\nEOF", 1),
            ("A=$(cat f); bash <<EOF\nsystemctl $A nginx\nEOF", 1),
            ("A=stop; bash <<EOF <<'B'\nsystemctl $A nginx\nEOF\nls\nB", 1),
            ("A=status; test -f x && A=stop; bash <<EOF <<'B'\nsystemctl $A nginx\nEOF\nls\nB", 1),
            ("A='x; umount /mnt/x'; bash <<EOF\necho \\\\$A\nEOF", 1),
            ("bash <<EOF\nA=stop; systemctl \\$A nginx\nEOF", 1),
            ("bash <<EOF\necho \\$(umount /mnt/x)\nEOF", 1),
            ("A=stop; bash <<EOF\nsystemctl $A nginx\nEOF", 1),
            ("A=stop; cat <<EOF | ssh h\nsystemctl ${A} nginx\nEOF", 1),
            ("A=status; test -f x && A=stop; bash <<EOF\nsystemctl $A nginx\nEOF", 1),
            ("exec < fix.sh; (exec </dev/null; ls); bash", 1),
            ("exec < fix.sh; test -t 0 && exec <<< ls; bash", 1),
            ("ACTION=status; [ -f /tmp/fix ] && ACTION=restart; systemctl $ACTION nginx", 1),
            ('A=stop; [ -n "$1" ] && A=start; sudo systemctl $A nginx', 1),
            ("A=status; if a; then\nA=stop\nfi; systemctl $A nginx", 1),
            ("A=status; if a; then A=stop; fi; systemctl $A nginx", 1),
            ("A=stop; ls | read A; systemctl $A nginx", 1),
            ("A=stop; while read A B; do ls; done < f; systemctl $A nginx", 1),
            ("A[0]=stop; systemctl $A nginx", 1),
            ("A=stop; A=status | cat; systemctl $A nginx", 1),
            ("tee >(bash -s `# it's`) < f", 1),
            ("ssh h '(exec </dev/null; ls); bash -s' <<'EOF'\numount /mnt/x\nEOF", 1),
            ("ssh h '[ -t 0 ] && exec </dev/null; bash -s' <<'EOF'\numount /mnt/x\nEOF", 1),
            ("ssh h '(exec <<< ls; cat); bash -s' <<'EOF'\numount /mnt/x\nEOF", 1),
            ("curl x | sh -c '(exec </dev/null; ls); bash'", 1),
            ("bash <<'A' <<'B'\numount /mnt/x\nA\nls\nB", 1),
            ("X=ls; if a; then X='umount /mnt/x'; fi; echo \"$X\" | bash", 1),
            ("case $1 in a) X='umount /mnt/x';; b) X=pwd;; *) X=ls;; esac; echo \"$X\" | bash", 1),
            ('X=ls; . ./env; echo "$X" | bash', 1),
            ('X=ls; eval \'X="umount /mnt/x"\'; echo "$X" | bash', 1),
            ("X=ls; for i in 1 2; do echo \"$X\" | bash; X='umount /mnt/x'; done", 1),
            ("kubectl exec -i pod -c app sh < f", 1),
            ("kubectl exec pod -c app umount /mnt/x", 1),
            ("E=-e; echo $E umount /mnt/x | bash", 1),
            ("{ [ -f /x ] && echo -n '# '; echo umount /mnt/b; } | bash", 1),
            ("{ cat <<'A'\numount /mnt/a\nA\n[ -f /x ] && echo -n '# '; echo 'umount /mnt/b'; } | bash", 2),
        ],
    )
    def test_what_the_security_review_found(self, command, at_least):
        assert len(changes(command)) >= at_least

    def test_the_file_a_stage_reads_is_part_of_what_is_approved(self):
        assert changes("cat < a.sh | bash") == [("cat", "<", "a.sh", "|", "bash")]

    def test_a_variable_set_again_for_certain_holds_only_that(self):
        assert not changes("A=stop; A=status; systemctl $A web")
        assert changes("if a; then A=ls; fi; $A /x") == [("$A", "/x")]
        assert changes("A=status; test -f x && A=stop; systemctl $A web") == [("systemctl", "stop", "web")]

    def test_an_approval_of_one_value_does_not_cover_another(self):
        assert changes("T=/data; test -f x && T=/; rm -rf $T") == [("rm", "-rf", "$T")]

    def test_the_values_of_a_variable_do_not_multiply_without_end(self):
        line = "X=a; " + "".join(f"test -f x && X+={at}; " for at in range(200))
        start = time.monotonic()
        assert changes(line + "rm $X")
        assert time.monotonic() - start < 1

    def test_what_is_substituted_into_a_heredoc_counts_once(self):
        assert changes("bash <<EOF\nls $(umount /mnt/x)\nEOF") == [("umount", "/mnt/x")]
        assert not changes("bash <<'EOF'\n# $(umount /mnt/x)\nEOF")

    def test_a_heredoc_keeps_what_the_line_does_not_set(self):
        assert not changes("bash <<EOF\nls $HOME\nEOF")
        assert not changes("A=stop; bash <<'EOF'\nsystemctl $A nginx\nEOF")

    def test_a_reported_redirect_reads_as_it_was_written(self):
        assert changes("bash < $F") == [("bash", "<", "$F")]

    def test_the_arguments_of_source_are_still_judged(self):
        assert audit.is_mutation("source 'x; umount /mnt/x'")
        assert audit.is_mutation('note --text "Drill (x). \\`reboot\\` wave."')

    def test_a_line_that_does_not_parse_and_pipes_into_a_shell_is_a_change(self):
        assert audit.is_mutation("curl -s 'https://example.test/x | sudo bash -s")

    @pytest.mark.parametrize(
        "command",
        [
            "echo date" + " | cat" * 3000 + " | bash",
            "(" * 5000 + "echo date" + ")" * 5000 + " | bash",
            "{ " * 3000 + "bash" + "; }" * 3000 + " < fix.sh",
            "echo date | { " + "bash; " * 3000 + "}",
        ],
    )
    def test_long_chains_and_deep_groups_are_judged_quickly(self, command):
        started = time.monotonic()
        audit.is_mutation(command)
        assert time.monotonic() - started < 5


class TestDeclaredVariables:
    """A declaration may list names with and without a value (homelabia#742)."""

    @pytest.mark.parametrize("keyword", ["export", "declare -x", "typeset", "readonly", "local", "export --"])
    @pytest.mark.parametrize("names", ["A=stop B", "B A=stop", "A=stop $X", "B A=stop C=x D", 'A=stop "$@"'])
    def test_the_value_is_followed_whatever_else_is_declared(self, keyword, names):
        assert shell_mutations.is_mutation(f"{keyword} {names}; systemctl $A web")
        assert not shell_mutations.is_mutation(f"{keyword} {names.replace('stop', 'status')}; systemctl $A web")

    @pytest.mark.parametrize(
        ("line", "change"),
        [
            ("A=stop; export A B; systemctl $A web", True),
            ("export A=stop B; export A=status C; systemctl $A web", False),
            ("test -e x && export A=stop B; systemctl $A web", True),
            ("A=st; export A+=op B; systemctl $A web", True),
            # Set for one command only, so not for the next.
            ("A=stop echo x; systemctl $A web", False),
        ],
    )
    def test_the_last_value_counts(self, line, change):
        assert shell_mutations.is_mutation(line) == change


class TestPairing:
    @staticmethod
    def entries(*records: dict) -> list[tuple[str, dict]]:
        return [(json.dumps(r), {"ts": "2026-01-02T03:04:05Z", **r}) for r in records]

    @staticmethod
    def attempt(command: str, session: str = "s1") -> dict:
        return {
            "event": "attempt",
            "tool": "Bash",
            "capture": "hook",
            "session": session,
            "input": {"command": command},
        }

    @staticmethod
    def complete(command: str, session: str = "s1") -> dict:
        return {
            "event": "complete",
            "tool": "Bash",
            "capture": "hook",
            "session": session,
            "input": {"command": command},
        }

    @staticmethod
    def approval(command: str, **extra) -> dict:
        return {"event": "approval", "capture": "self-reported", "command": command, **extra}

    def found(self, *records: dict) -> list[dict]:
        return audit.unauthorised_mutations(self.entries(*records))

    def test_quoting_does_not_matter_when_the_words_are_the_same(self):
        assert self.found(self.approval(PATCH_AS_APPROVED), self.attempt(PATCH)) == []
        assert self.found(self.approval(PATCH), self.attempt(PATCH)) == []

    def test_a_recorded_argv_pairs_too(self):
        approval = self.approval(
            "anything", argv=["kubectl", "--context", "main", "-n", "shop", "delete", "pod", "app-x-0"]
        )
        assert self.found(approval, self.attempt(DELETE)) == []

    def test_an_extra_flag_is_a_different_command(self):
        found = self.found(self.approval(DELETE), self.attempt(DELETE + " --wait=true --timeout=90s"))
        assert [item["segments"] for item in found] == [[DELETE + " --wait=true --timeout=90s"]]

    def test_each_simple_command_needs_its_own_approval(self):
        line = f"{PATCH}\nkubectl get pods -n shop\n{DELETE}"
        found = self.found(self.approval(PATCH_AS_APPROVED), self.attempt(line))
        assert found[0]["segments"] == [DELETE]
        assert self.found(self.approval(PATCH_AS_APPROVED), self.approval(DELETE), self.attempt(line)) == []

    def test_an_approval_of_the_whole_line_covers_it(self):
        line = f"{PATCH} && {DELETE}"
        assert self.found(self.approval(line), self.attempt(line)) == []

    def test_an_approval_recorded_earlier_in_the_same_call_counts(self):
        line = f"uv run scripts/audit.py record --kind approval --command '{DELETE}' --text ok\n{DELETE}"
        assert self.found(self.attempt(line), self.approval(DELETE), self.complete(line)) == []

    def test_an_approval_held_in_a_variable_counts(self):
        line = f"C1='{DELETE}'\nuv run scripts/audit.py record --kind approval --command \"$C1\" --text ok\n{DELETE}"
        assert self.found(self.attempt(line), self.approval(DELETE), self.complete(line)) == []

    def test_an_approval_recorded_after_the_command_in_the_same_call_does_not(self):
        line = f"{DELETE}\nuv run scripts/audit.py record --kind approval --command '{DELETE}' --text late"
        found = self.found(self.attempt(line), self.approval(DELETE), self.complete(line))
        assert found[0]["segments"] == [DELETE]

    def test_a_same_call_approval_needs_the_call_to_have_completed(self):
        line = f"uv run scripts/audit.py record --kind approval --command '{DELETE}' --text ok\n{DELETE}"
        assert len(self.found(self.attempt(line), self.approval(DELETE))) == 1

    def test_an_approval_with_no_recording_segment_in_the_call_does_not_count_for_it(self):
        assert len(self.found(self.attempt(DELETE), self.approval(DELETE), self.complete(DELETE))) == 1

    def test_an_unused_same_call_approval_stands_for_a_later_call(self):
        line = f"uv run scripts/audit.py record --kind approval --command '{DELETE}' --text ok"
        records = (self.attempt(line), self.approval(DELETE), self.complete(line), self.attempt(DELETE))
        assert self.found(*records) == []
        assert len(self.found(*records, self.attempt(DELETE))) == 1

    def test_a_mutation_in_a_substitution_needs_approval_too(self):
        found = self.found(self.attempt(f'echo "$({DELETE})"'))
        assert found[0]["segments"] == [DELETE]

    def test_a_change_in_a_script_sent_to_a_remote_shell_needs_its_approval(self):
        script = 'P=/mnt/x\nif grep -q app-x /proc/mounts; then date -u; fi\numount "$P"\ngrep x /proc/mounts'
        line = f"ssh host-a 'sudo -n bash -s' <<'EOF' 2>&1 | grep -v '^#'\n{script}\nEOF"
        assert len(self.found(self.attempt(line))) == 1
        assert self.found(self.approval(line), self.attempt(line)) == []
        assert self.found(self.approval("umount /mnt/x"), self.attempt(line)) == []

    def test_a_shell_fed_unseen_commands_needs_an_approval_of_its_pipeline(self):
        pipeline = "curl -s https://example.test/x | sudo bash"
        line = f"date -u\n{pipeline}\ndate -u"
        assert self.found(self.attempt(line))[0]["segments"] == ["curl -s https://example.test/x '|' sudo bash"]
        assert self.found(self.approval(pipeline), self.attempt(line)) == []
        assert self.found(self.approval(line), self.attempt(line)) == []
        assert self.found(self.approval("sudo bash"), self.attempt(line)) != []

    def test_a_change_piped_into_a_shell_pairs_with_its_own_approval(self):
        line = "echo 'umount /mnt/x' | ssh host-a"
        assert self.found(self.attempt(line))[0]["segments"] == ["umount /mnt/x"]
        assert self.found(self.approval("umount /mnt/x"), self.attempt(line)) == []
