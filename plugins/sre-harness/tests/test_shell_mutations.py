"""Mutation detection per simple command, and approval pairing (claude-plugins#32)."""

from __future__ import annotations

import json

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
