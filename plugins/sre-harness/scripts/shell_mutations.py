"""Decide which simple commands in a shell line change a system.

Used by audit.py to find mutations that ran without an approval. The model:

* A command line is split into simple commands at unquoted operators and newlines.
  Comments, heredoc bodies and command substitutions are taken out first.
* Each simple command is judged by its program word, after leading variable
  assignments, shell keywords and wrappers (sudo, timeout, env, ...) are removed.
* Carriers run another command: ssh's remote command, sh/bash/su -c, watch, xargs,
  find -exec, docker exec, kubectl exec. What they carry is judged the same way.
* Any other argument that holds whitespace or shell syntax is parsed again as a
  command line, since a program may run it; plain prose starts with an ordinary
  word and is not a mutation.
* A heredoc body is data, unless the command it feeds reads commands from stdin
  (a shell with no -c, ssh with no remote command), itself or through what it carries:
  ssh host 'sudo bash -s', docker exec -i c sh. A substitution is always run.
* What a pipe or a redirect feeds such a shell is judged too, when the line shows it (echo,
  printf, a here-string). When it does not (curl … | bash, bash < file), the pipeline is a
  mutation: something ran, and the log cannot say what (shell_feeds.py, homelabia#737).

It fails closed: a command line too long to classify is a mutation; one that cannot
be parsed is matched by its whole text; a nested argument that cannot be parsed is
matched at every place a command could start in it.
"""

from __future__ import annotations

import itertools
import math
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from program_writes import (
    KNOWN_FOLDERS,
    PROGRAM_WRITES,
    UNPARSED_WRITES,
    find_writes,
    kubectl_subcommand_writes,
    sql_from_stdin,
    systemctl_subcommand_writes,
)
from shell_feeds import (
    ASSIGNMENT,
    CLOSING,
    HEREDOC_MARK,
    LEADING_KEYWORDS,
    LIVE,
    OPENING,
    SUB_MARK,
    UNSEEN,
    VARIABLE_WORD,
    Feed,
    Feeds,
    Segment,
)
from shell_split import Heredoc, Prepared, Unparsable, first_word, heredoc_substitutions, prepare, split

MAX_CLASSIFY = 20000
MAX_DEPTH = 8
MAX_EXPANSIONS = 64

# The whole-text fallback for a command line that cannot be parsed. Deliberately broad:
# a false positive costs a line in a report, a false negative hides an unapproved change.
MUTATING = tuple(
    re.compile(pattern)
    for pattern in (
        r"\bkubectl\b.{0,400}\b(delete|apply|create|patch|replace|edit|scale|cordon|uncordon|drain|taint|label)\b",
        r"\bkubectl\b.{0,400}\b(annotate|set)\b",
        r"\bkubectl\b.{0,400}\brollout\s+(restart|undo|pause|resume)\b",
        r"\bhelm\b.{0,400}\b(install|upgrade|uninstall|rollback|delete)\b",
        r"\bsystemctl\b.{0,200}\b(start|stop|restart|reload|enable|disable|kill|mask|unmask)\b",
        r"\bservice\s+\S{1,100}\s+(start|stop|restart|reload)\b",
        r"\bdocker\b.{0,200}\b(restart|stop|start|kill|rm|rmi|prune|run|exec|create|pause|unpause)\b",
        r"\b(docker\s+compose|docker-compose)\b.{0,200}\b(up|down|restart|stop|start|rm|pull)\b",
        r"\b(docker\s+compose|docker-compose)\b.{0,200}\b(run|kill|create|pause|unpause|scale)\b",
        r"\b(crictl|ctr)\b.{0,200}\b(rm|rmp|rmi|stop|stopp|kill)\b",
        r"\bterraform\b.{0,200}\b(apply|destroy|import|taint|untaint)\b|\bterraform\s+state\s+(rm|mv)\b",
        r"\bansible(-playbook)?\b",
        r"\b(reboot|shutdown|poweroff|halt)\b|\binit\s+[06]\b",
        r"\b(rm|rmdir|mv|truncate|shred|dd|mkfs\S{0,20}|fsck\S{0,20}|mount|umount|chmod|chown|ln)\s",
        r"\b(kill|pkill|killall)\b",
        r"\bgit\b.{0,200}\b(push|reset|rebase|merge|revert)\b",
        # The API commit that replaces git push under the writer App (homelabia#623, ADR 0038).
        r"\bgh_commit\.py\b",
        r"\b(apt|apt-get|dnf|yum|snap|pip|npm)\b.{0,200}\b(install|remove|purge|upgrade|refresh|uninstall)\b",
        r"\b(iptables|nft)\b|\bip\s+(route|link|addr)\s+(add|del|delete|replace|flush|set)\b",
        r"\bqm\s+(start|stop|shutdown|reset|reboot|destroy|set|migrate)\b",
        r"\btee\b|\bsed\s+(-\S{0,8}i|--in-place)",
        # A pipe into a shell with no script: what it ran is not in the line (homelabia#737).
        r"\|&?\s*(sudo\s+(-\S+\s+){0,5})?(\S{1,40}/)?(ba|z|da|k|a|mk|c|tc)?sh(\s+-\S+){0,5}\s*($|[;&|)\n])",
        *UNPARSED_WRITES,
    )
)
# Where a command can start inside text that is not valid shell: the start, or after an operator or quote.
COMMAND_START = re.compile(r"(?:^|[;&|\n(`'\"])\s*(?:(?:sudo(?:\s+-\S+)*|nohup|timeout\s+\S+|env|exec|command)\s+)*")

# The harness's own record-keeping changes the tracker and the audit branch; that is not a
# system change. Only a segment that is itself one plain call of a harness script is exempt.
HARNESS_SCRIPTS = frozenset(
    {"incident.py", "timeline.py", "audit.py", "autonomy.py", "catalog_sync.py", "catalog_check.py", "validate_site.py"}
)
SCRIPTS_DIR = Path(__file__).resolve().parent
SUBSTITUTION = re.compile(r"\$\(|`|<\(|>\(")

DATA_KEYWORDS = frozenset({"for", "case", "select", "in", "done", "fi", "esac", "function", "[[", "]]"})
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "fish", "csh", "tcsh"})
ATTACHED_OPTION_NAME = frozenset({"zsh", "ksh", "mksh"})  # shells that read '-oerrexit' as '-o errexit'
STDIN_FILES = frozenset({"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"})
SIMPLE_WORD = re.compile(r"[A-Za-z0-9-]+")
SETS_VARIABLES = frozenset({"for", "select", "read", "mapfile", "readarray", "getopts", "unset"})
LOOPS = frozenset({"for", "while", "until", "select"})
DECLARATIONS = frozenset({"export", "local", "readonly", "declare", "typeset"})


@dataclass
class Unit:
    """One simple command of a line, and the simple commands within it that change a system."""

    argv: tuple[str, ...]
    hits: list[tuple[str, ...]]
    reads_stdin: bool = False


# --------------------------------------------------------------------------- wrappers and carriers


def _takes_next(word: str, takes_value: frozenset[str], attached_only: str = "") -> bool:
    """Whether a group of short options ends in one whose value is the next word.

    Reading stops at the first option that takes a value, at one whose value can only be attached,
    and at anything that is not an option letter: the rest is a value (-i=false, -n/proc/1/ns/net).
    """
    for at, letter in enumerate(word[1:], start=1):
        if letter in attached_only or not letter.isalnum():
            return False
        if f"-{letter}" in takes_value:
            return at == len(word) - 1
    return False


def _after_options(words: list[str], takes_value: frozenset[str], skip: int = 0, attached_only: str = "") -> list[str]:
    """The words after a program's options and its first `skip` operands.

    In a group of short options, the first that takes a value ends it: the value is the rest of
    the word (-uroot), or the next word when nothing is left (-itu root).
    """
    i = 1
    while i < len(words):
        word = words[i]
        if word == "--":
            i += 1
            break
        if word.startswith("-") and len(word) > 1:
            long = word.startswith("--")
            i += 2 if (word in takes_value if long else _takes_next(word, takes_value, attached_only)) else 1
            continue
        break
    return words[i + skip :]


def _shell_payload(words: list[str]) -> tuple[str, object] | None:
    """What a shell runs: ('shell', script) for -c, ('stdin',) when it reads commands from stdin."""
    attached = words[0].rsplit("/", 1)[-1] in ATTACHED_OPTION_NAME
    script = from_stdin = False
    i = 1
    while i < len(words) and words[i].startswith(("-", "+")):
        word = words[i]
        i += 1
        if word in ("-", "--"):
            break  # what follows is an operand, whatever it looks like
        if word.startswith("--"):
            i += word in ("--rcfile", "--init-file")
            continue
        if attached and "o" in word[1:-1]:
            word = word[: word.index("o")]  # -oerrexit: what follows the o is its value, not more options
        script = script or (word[0] == "-" and "c" in word)
        from_stdin = from_stdin or (word[0] == "-" and "s" in word)
        for _option in re.findall("[oO]", word):
            # -o and -O take the next word, also from inside a cluster: -euo pipefail
            i += i < len(words) and not words[i].startswith(("-", "+"))
    operands = words[i:]
    if script:
        return ("shell", operands[0]) if operands else None
    if from_stdin or not operands or operands[0] in STDIN_FILES:
        return ("stdin", None)  # with -s, the operands are the script's arguments
    return None  # a script file: what it does is not in the command line


def _ssh_payload(words: list[str]) -> tuple[str, object]:
    takes_value = frozenset("-B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -P -p -Q -R -S -W -w".split())
    # ssh reads options after the host as well: 'ssh host -p 22 command'.
    remote = _after_options(_after_options(words, takes_value), takes_value)
    return ("shell", " ".join(remote)) if remote else ("stdin", None)


def _sudo_payload(words: list[str]) -> tuple[str, object]:
    rest = _after_options(
        words, frozenset("-u -g -C -D -h -p -r -t -U -T -R --user --group --prompt --chdir --host".split())
    )
    if not rest and any(re.fullmatch(r"-[A-Za-z]*[is][A-Za-z]*|--shell|--login", word) for word in words):
        return ("stdin", None)  # a root shell reading commands, from a heredoc or pipe
    return ("argv", rest)


def _doas_payload(words: list[str]) -> tuple[str, object]:
    rest = _after_options(words, frozenset({"-u", "-C"}))
    return ("argv", rest) if rest or "-s" not in words else ("stdin", None)


def _su_payload(words: list[str]) -> tuple[str, object]:
    for index, word in enumerate(words):
        if word in ("-c", "--command") and index + 1 < len(words):
            return ("shell", words[index + 1])
        if word.startswith("--command="):
            return ("shell", word.split("=", 1)[1])
    return ("stdin", None)


def _watch_payload(words: list[str]) -> tuple[str, object]:
    rest = _after_options(words, frozenset("-n --interval -q --equexit".split()))
    return ("argv", rest) if "-x" in words or "--exec" in words else ("shell", " ".join(rest))


def _find_payloads(words: list[str]) -> list[list[str]]:
    """Every command a find runs: it may have several -exec."""
    payloads = []
    for index, word in enumerate(words):
        if word in ("-exec", "-execdir", "-ok", "-okdir"):
            rest = words[index + 1 :]
            end = next((i for i, w in enumerate(rest) if w in (";", "+")), len(rest))
            payloads.append(rest[:end])
    return payloads


def _env_payload(words: list[str]) -> tuple[str, object]:
    for index, word in enumerate(words):
        if word in ("-S", "--split-string") and index + 1 < len(words):
            return ("shell", " ".join(words[index + 1 :]))
    return ("argv", _after_options(words, frozenset("-u --unset -C --chdir".split())))


def _argv(takes_value: str = "", skip: int = 0, attached_only: str = "") -> Callable[[list[str]], tuple[str, object]]:
    options = frozenset(takes_value.split())
    return lambda words: ("argv", _after_options(words, options, skip, attached_only))


WRAPPERS: dict[str, Callable[[list[str]], tuple[str, object] | None]] = {
    "sudo": _sudo_payload,
    "eval": lambda words: ("shell", " ".join(words[1:])),
    "doas": _doas_payload,
    "env": _env_payload,
    "timeout": _argv("-s -k --signal --kill-after", skip=1),
    "nice": _argv("-n --adjustment"),
    "ionice": _argv("-c -n -p --class --classdata"),
    "nohup": _argv(),
    "setsid": _argv(),
    "stdbuf": _argv("-i -o -e --input --output --error"),
    "time": _argv("-f -o --format --output"),
    "command": lambda words: None if {"-v", "-V"} & set(words) else ("argv", _after_options(words, frozenset())),
    "builtin": _argv(),
    "exec": _argv("-a"),
    "unbuffer": _argv(),
    "chroot": _argv("--userspec --groups", skip=1),
    "flock": _argv("-w -E --timeout --conflict-exit-code", skip=1),
    "nsenter": _argv("-t --target -S --setuid -G --setgid", attached_only="muinpCUTrw"),
    "xargs": _argv(
        "-I -n -P -L -d -E -s -a --arg-file --max-args --max-procs --max-chars --delimiter", attached_only="iel"
    ),
    "watch": _watch_payload,
    "ssh": _ssh_payload,
    "su": _su_payload,
}


# --------------------------------------------------------------------------- programs that change a system


def _has_verb(words: list[str], verbs: frozenset[str]) -> bool:
    """A word that is one of the verbs, or a plain hyphenated word with one of them in it (try-restart)."""
    return any(
        word in verbs or (SIMPLE_WORD.fullmatch(word) is not None and any(part in verbs for part in word.split("-")))
        for word in words
    )


def _verbs(verbs: str) -> Callable[[list[str]], bool]:
    names = frozenset(verbs.split())
    return lambda words: _has_verb(words[1:], names)


def _has_operand(words: list[str]) -> bool:
    return len(words) > 1


def _mount(words: list[str]) -> bool:
    """A mount with an operand mounts something; with options alone it lists what is mounted."""
    if {"-a", "--all", "--source", "--target"} & {word.split("=", 1)[0] for word in words}:
        return True
    return bool(_after_options(words, frozenset("-t -o -O -L -U -T --types --options --test-opts".split())))


def _sed(words: list[str]) -> bool:
    return any(
        word.startswith("--in-place") or (re.fullmatch(r"-[A-Za-z]*i\S*", word) is not None and word != "-i-")
        for word in words[1:]
    )


SYSTEMCTL_VERBS = frozenset(
    "start stop restart reload enable disable kill mask unmask reboot poweroff halt shutdown isolate".split()
)


def _systemctl(words: list[str]) -> bool:
    return _has_verb(words[1:], SYSTEMCTL_VERBS) or systemctl_subcommand_writes(words)


def _terraform(words: list[str]) -> bool:
    if _has_verb(words[1:], frozenset("apply destroy import taint untaint".split())):
        return True
    return "state" in words and _has_verb(words[words.index("state") + 1 :], frozenset({"rm", "mv"}))


def _packages(words: list[str]) -> bool:
    tools = {"apt", "apt-get", "dnf", "yum", "snap", "pip", "npm"}
    first = next((i for i, word in enumerate(words) if word in tools), None)
    verbs = frozenset("install remove purge upgrade refresh uninstall".split())
    return first is not None and _has_verb(words[first + 1 :], verbs)


def _ip(words: list[str]) -> bool:
    rest = [word for word in words[1:] if not word.startswith("-")]
    verbs = {"add", "del", "delete", "replace", "flush", "set"}
    return len(rest) >= 2 and rest[0] in ("route", "link", "addr") and rest[1] in verbs


RULES: dict[str, Callable[[list[str]], bool]] = {
    "helm": _verbs("install upgrade uninstall rollback delete"),
    "systemctl": _systemctl,
    "service": lambda words: len(words) > 2 and words[2] in ("start", "stop", "restart", "reload"),
    "crictl": _verbs("rm rmp rmi stop stopp kill"),
    "ctr": _verbs("rm rmp rmi stop stopp kill"),
    "terraform": _terraform,
    "init": lambda words: len(words) > 1 and words[1] in ("0", "6"),
    "dd": lambda words: any(word.startswith("of=") for word in words[1:]),
    "mount": _mount,
    "git": _verbs("push reset rebase merge revert"),
    # The API commit that replaces git push under the writer App (homelabia#623, ADR 0038).
    "gh_commit.py": lambda _words: True,
    "ip": _ip,
    "qm": lambda words: len(words) > 1 and words[1] in "start stop shutdown reset reboot destroy set migrate".split(),
    "sed": _sed,
    "tee": lambda _words: True,
    "nft": lambda _words: True,
    **dict.fromkeys(("reboot", "shutdown", "poweroff", "halt", "kill", "pkill", "killall"), lambda _words: True),
    **dict.fromkeys(("rm", "rmdir", "mv", "truncate", "shred", "umount", "chmod", "chown", "ln"), _has_operand),
}
KUBECTL_VERBS = frozenset(
    "delete apply create patch replace edit scale cordon uncordon drain taint label annotate set".split()
)
KUBECTL_EXEC_OPTIONS = frozenset(
    "-c --container -n --namespace -f --filename --context --kubeconfig --pod-running-timeout".split()
)
DOCKER_VERBS = frozenset("restart stop start kill rm rmi prune run create pause unpause".split())
COMPOSE_VERBS = frozenset("up down restart stop start rm pull run kill create pause unpause scale".split())
DOCKER_OPTIONS = frozenset("-c --context -H --host --config -l --log-level --tlscacert --tlscert --tlskey".split())
DOCKER_EXEC_OPTIONS = frozenset("-e --env -u --user -w --workdir --env-file --detach-keys --index".split())
COMPOSE_OPTIONS = DOCKER_OPTIONS | frozenset(
    "-f --file -p --project-name --profile --env-file --project-directory --ansi --progress --parallel".split()
)
DOCKER_OBJECTS = frozenset("container image volume network system builder service stack node plugin secret".split())


# Scripts run through a launcher that write somewhere: 'uv run … <script>' and 'python3 … <script>' count as
# writes. Any word naming one does: modelling which launcher options take a value would let an unlisted one
# ('-w x') shift the parse and hide the script, so this fails towards flagging.
SCRIPT_WRITES = frozenset({"gh_commit.py"})


def _launched_write(words: list[str]) -> bool:
    """Whether 'uv run …' or 'python3 …' names one of SCRIPT_WRITES anywhere in its arguments."""
    return any(word.rsplit("/", 1)[-1] in SCRIPT_WRITES for word in words[1:])


def _program_rule(program: str, words: list[str]) -> bool:
    if program in RULES:
        return RULES[program](words)
    if (program == "uv" and words[1:2] == ["run"]) or re.fullmatch(r"python3?(\.\d+)?", program):
        return _launched_write(words) or _packages(words)
    if program.startswith(("ansible", "iptables", "mkfs", "fsck")):
        return program.startswith(("ansible", "iptables")) or _has_operand(words)
    return _packages(words)


# --------------------------------------------------------------------------- classification


def is_harness_call(tokens: list[str]) -> bool:
    """True only for a plain call of one of this plugin's own scripts.

    Accepted forms: '<script> …', 'uv run <script> …', 'python3 <script> …'. No
    option may sit between the launcher and the script: an option could name
    other code to run. The script must be given as an absolute path to a file
    in this plugin's scripts directory, not merely a path that ends the same way.
    """
    words = list(tokens)
    if words[:2] == ["uv", "run"]:
        words = words[2:]
    elif words and re.fullmatch(r"python3?(\.\d+)?", words[0]):
        words = words[1:]
    if not words or words[0].startswith("-"):
        return False
    try:
        given = Path(words[0]).expanduser()
        # A relative path would be resolved against wherever verify happens to run, not
        # where the command ran. Only an absolute path can be trusted to name our script.
        if not given.is_absolute():
            return False
        script = given.resolve()
    except (OSError, RuntimeError):
        return False
    return script.parent == SCRIPTS_DIR and script.name in HARNESS_SCRIPTS and script.is_file()


@dataclass(frozen=True)
class _Context:
    """Where a simple command sits: how deep, the line's variables, and whether a program really runs it.

    A speculative command comes from an argument parsed again because its program might run it;
    an expansion in its program position is ordinary text, not a command whose name is unknown.
    """

    depth: int = 0
    variables: dict[str, tuple[str, ...]] = field(default_factory=dict)
    speculative: bool = False

    def inner(self, speculative: bool | None = None) -> _Context:
        return _Context(self.depth + 1, self.variables, self.speculative if speculative is None else speculative)

    def fresh(self, speculative: bool | None = None) -> _Context:
        """For a new shell (ssh's remote side, sh -c, a heredoc fed to a shell): no variables carried over.

        A folder such as HOME that the line has set may be exported, so there it is unknown.
        """
        unknown = {name: ("$",) for name in KNOWN_FOLDERS & self.variables.keys()}
        return _Context(self.depth + 1, unknown, self.speculative if speculative is None else speculative)


def _payload_hits(payload: tuple[str, object], ctx: _Context) -> tuple[list[tuple[str, ...]], bool]:
    kind, value = payload
    if kind == "stdin":
        return [], True
    if kind == "shell":
        found = nested_units(str(value), ctx.fresh())
        # The carried commands share the carrier's stdin, so a shell among them may run what it is fed.
        return [hit for unit in found for hit in unit.hits], any(unit.reads_stdin for unit in found)
    return classify(list(value), ctx.inner())  # type: ignore[arg-type]


EMBEDDED_VARIABLE = re.compile(r"\$(?:\{(\w+)\}|(\w+))")


def _readings(words: list[str], ctx: _Context) -> list[list[str]]:
    """The words with the variables inside them ('$D/app.conf') replaced by each value the line gives them."""
    found = {a or b for word in words for a, b in EMBEDDED_VARIABLE.findall(word)}
    names = sorted(found & ctx.variables.keys())
    if not names:
        return [words]
    choices = [ctx.variables[name] or ("$",) for name in names]
    if math.prod(map(len, choices)) > MAX_EXPANSIONS:
        choices = [("$",)] * len(names)  # too many to try: all of them unknown
    readings = []
    for values in itertools.product(*choices):
        # A value the line sets but does not show ("$") is marked as unknown, whatever the variable is called.
        value_of = {name: "\x00" if value == "$" else value for name, value in zip(names, values, strict=True)}
        readings.append(
            [EMBEDDED_VARIABLE.sub(lambda m, v=value_of: v.get(m[1] or m[2], m[0]), word) for word in words]
        )
    return readings


def _kubectl(words: list[str], ctx: _Context) -> tuple[list[tuple[str, ...]], bool]:
    head, tail = (words[: words.index("--")], words[words.index("--") + 1 :]) if "--" in words else (words, [])
    hits: list[tuple[str, ...]] = []
    rollout = "rollout" in head and _has_verb(head, frozenset({"restart", "undo", "pause", "resume"}))
    if _has_verb(head[1:], KUBECTL_VERBS) or rollout or any(map(kubectl_subcommand_writes, _readings(head, ctx))):
        hits.append(tuple(words))
    if "exec" in head and not tail:
        # The old form has no '--': 'kubectl exec -i pod sh'.
        tail = _after_options(_after_options(head[head.index("exec") :], KUBECTL_EXEC_OPTIONS), KUBECTL_EXEC_OPTIONS)
    if "exec" in head and tail:
        carried, reads_stdin = classify(tail, ctx.inner())
        return hits + carried, reads_stdin
    return hits, False


def _docker(words: list[str], ctx: _Context) -> tuple[list[tuple[str, ...]], bool]:
    rest = _after_options(words, DOCKER_OPTIONS)
    if not rest:
        return [], False
    sub, args = rest[0], rest[1:]
    if sub in DOCKER_OBJECTS and args:
        sub, args = args[0], args[1:]
    if sub == "exec":
        carried = _after_options(["exec", *args], DOCKER_EXEC_OPTIONS)
        return classify(carried[1:], ctx.inner()) if len(carried) > 1 else ([], False)
    if sub == "compose":
        return _compose(words, args, ctx)
    return ([tuple(words)] if sub in DOCKER_VERBS else []), False


def _compose(words: list[str], args: list[str], ctx: _Context) -> tuple[list[tuple[str, ...]], bool]:
    """docker compose or docker-compose, given the words after its name."""
    rest = _after_options(["compose", *args], COMPOSE_OPTIONS)
    reads_stdin = False
    if rest[:1] != ["exec"] and "exec" in args:
        rest = args[args.index("exec") :]  # an option that is not modelled must not hide what exec runs
    if rest[:1] == ["exec"]:
        carried = _after_options(rest, DOCKER_EXEC_OPTIONS)
        hits, reads_stdin = classify(carried[1:], ctx.inner()) if len(carried) > 1 else ([], False)
        if hits:
            return hits, reads_stdin
    return ([tuple(words)] if _has_verb(args, COMPOSE_VERBS) else []), reads_stdin


def _find(words: list[str], ctx: _Context) -> tuple[list[tuple[str, ...]], bool]:
    """find deletes or writes a file by itself, and runs a command with -exec."""
    hits = [tuple(words)] if any(map(find_writes, _readings(words, ctx))) else []
    reads_stdin = False
    for payload in _find_payloads(words):
        carried, reads = classify(payload, ctx.inner())
        hits += carried
        reads_stdin = reads_stdin or reads
    return hits, reads_stdin


# Programs that change a system themselves and also run a command they are given.
CARRIERS = {"kubectl": _kubectl, "docker": _docker, "find": _find}


def _expansions(words: list[str], variables: dict[str, tuple[str, ...]]) -> list[list[str]] | None:
    """The words with each variable replaced by a value it may hold, latest first; None when there are too many."""
    names = {match.group(1) for word in words if (match := VARIABLE_WORD.fullmatch(word))} & variables.keys()
    if math.prod(len(variables[name]) for name in names) > MAX_EXPANSIONS:
        return None
    choices = itertools.product(*(reversed(variables[name]) for name in sorted(names)))
    # A value the line does not show leaves the variable as it is written.
    return [
        _expand(words, {name: value for name, value in zip(sorted(names), values, strict=True) if value != "$"})
        for values in choices
    ]


def _expand(words: list[str], variables: dict[str, str]) -> list[str]:
    """Words that are a variable set earlier in the line ('C1=...; $C1') replaced by its value.

    In program position the value is split into words, as the shell splits an unquoted
    expansion; elsewhere it stays one word.
    """
    expanded = []
    for index, word in enumerate(words):
        match = VARIABLE_WORD.fullmatch(word)
        if match is None or match.group(1) not in variables:
            expanded.append(word)
            continue
        value = variables[match.group(1)]
        if index:
            expanded.append(value)
            continue
        try:
            expanded.extend(shlex.split(value))
        except ValueError:
            expanded.append(value)
    return expanded


def classify(
    argv: list[str], ctx: _Context | None = None, substituted: bool = False
) -> tuple[list[tuple[str, ...]], bool]:
    """(the simple commands in this one that change a system, whether it reads commands from stdin)."""
    ctx = ctx or _Context()
    words = list(argv)
    while words and (ASSIGNMENT.match(words[0]) or words[0] in LEADING_KEYWORDS):
        name = _assigned_name(words.pop(0))  # its value is data, unless it is run later as a command
        if name in KNOWN_FOLDERS:
            ctx = _Context(ctx.depth, {**ctx.variables, name: ("$",)}, ctx.speculative)
    expansions = _expansions(words, ctx.variables)
    if expansions is None:
        return [tuple(words)], False
    judged = [_classify(expansion, ctx, substituted) for expansion in expansions]
    # A variable set under a condition may hold any of its values. When they make different changes, the command
    # is reported as written: an approval of one of the changes does not cover the others.
    changing = [hits for hits, _reads in judged if hits]
    differ = any(hits != changing[0] for hits in changing)
    return [tuple(words)] if differ else changing[0] if changing else [], any(reads for _hits, reads in judged)


def _classify(words: list[str], ctx: _Context, substituted: bool) -> tuple[list[tuple[str, ...]], bool]:
    """classify() for one reading of a command's variables."""
    if not words or words[0] in DATA_KEYWORDS or words[0] in DECLARATIONS:
        return [], False  # loop and case headers, and declarations, hold data
    if ctx.depth > MAX_DEPTH:
        return [tuple(words)], False
    if not substituted and is_harness_call(words):
        return [], False
    return _judge(words, ctx)


def _judge(words: list[str], ctx: _Context) -> tuple[list[tuple[str, ...]], bool]:
    """classify() for a simple command reduced to its program and arguments."""
    program = words[0].rsplit("/", 1)[-1]
    if "$" in program or "\x00" in program:
        # The program is an expansion whose value is not in the line: fail closed, where a program really runs.
        return ([] if ctx.speculative else [tuple(words)]), False
    if program in ("microk8s", "busybox") and len(words) > 1:
        words, program = words[1:], words[1]
    if program.startswith("-"):
        program = "find"  # the splitter ends a command at '\\;', so this is the rest of a 'find … -exec … \\; -delete'
    if program in ("source", ".") and STDIN_FILES.intersection(words[1:2]):
        return [], True
    payload: tuple[str, object] | None = None
    if program in WRAPPERS:
        payload = WRAPPERS[program](words)
    elif program in SHELLS:
        payload = _shell_payload(words)
    elif program in CARRIERS:
        return CARRIERS[program](words, ctx)
    elif program == "docker-compose":
        return _compose(words, words[1:], ctx)
    else:
        return _plain(program, words, ctx), False
    return _payload_hits(payload, ctx) if payload else ([], False)


def _plain(program: str, words: list[str], ctx: _Context) -> list[tuple[str, ...]]:
    """A program that is not a carrier: its own rule, and any argument it could run as a command."""
    if program in PROGRAM_WRITES:
        changes = any(PROGRAM_WRITES[program](reading) for reading in _readings(words, ctx))
        # In text that may be prose ('psql was down'), a client with no statement is just a word.
        changes = changes or (not ctx.speculative and sql_from_stdin(words))
    else:
        changes = _program_rule(program, words)
    hits = [tuple(words)] if changes else []
    for word in words[1:]:
        # A program may run an argument as a command; prose begins with an ordinary word and is not one.
        if any(char.isspace() for char in word) or SUBSTITUTION.search(word):
            hits.extend(hit for unit in nested_units(word, ctx.fresh(speculative=True)) for hit in unit.hits)
    return hits


def _text_fallback(text: str, anchored: bool) -> bool:
    if not anchored:
        return any(pattern.search(text) for pattern in MUTATING)
    starts = {match.end() for match in COMMAND_START.finditer(text)}
    return any(pattern.match(text, start) for start in starts for pattern in MUTATING)


def units(command: str, ctx: _Context | None = None) -> list[Unit] | None:
    """The simple commands of a line, in the order they run, each with its mutations; None if unparsable."""
    ctx = ctx or _Context()
    try:
        prepared = prepare(command)
        segments = split(prepared.text)
    except (Unparsable, ValueError):
        return None
    for segment in segments:
        _put_heredoc_in_place(segment, prepared.heredocs)
    return _Line(prepared, segments, _Context(ctx.depth, dict(ctx.variables), ctx.speculative)).judge()


class _Line:  # pylint: disable=too-few-public-methods,too-many-instance-attributes
    """The judging of one parsed line, segment by segment."""

    def __init__(self, prepared: Prepared, segments: list[Segment], ctx: _Context) -> None:
        self.prepared, self.segments, self.ctx = prepared, segments, ctx
        self.feeds = Feeds(segments, ctx.variables)
        self.result: list[Unit] = []
        self.judged: set[int] = set()  # the substitutions judged so far
        self.parens = self.groups = 0  # how many are open
        self.looped = 0  # the segments whose assignments a loop has brought forward
        self.printed: dict[int, list[Unit]] = {}  # the units of each segment, whose output a shell may turn out to run

    def judge(self) -> list[Unit]:
        for index, segment in enumerate(self.segments):
            self._look_ahead(index, segment)
            _remember_assignments(segment.argv, self.ctx.variables, self._may_not_run(index, segment))
            self._segment(index, segment)
            _forget_values(segment.argv, self.ctx.variables)
        for number in range(len(self.prepared.subs)):
            if number not in self.judged:
                self.result.extend(_substitution(self.prepared, number, self.ctx))
        return self.result

    def _look_ahead(self, index: int, segment: Segment) -> None:
        """At the start of a loop, take in what its body sets: the next round starts with that."""
        if index < self.looped or not LOOPS.intersection(segment.argv[: first_word(segment.argv) + 1]):
            return
        ends = [at for at in range(index, len(self.segments)) if self.segments[at].argv[:1] == ["done"]]
        self.looped = max(ends, default=len(self.segments))
        for later in self.segments[index : self.looped]:
            _remember_assignments(later.argv, self.ctx.variables, may_not_run=True)

    def _may_not_run(self, index: int, segment: Segment) -> bool:
        """Whether an assignment here may not count for the rest of the line: conditional, or in a group or subshell."""
        operators = "".join(segment.before)
        self.parens = max(0, self.parens + operators.count("(") - operators.count(")"))
        if segment.argv[:1] and segment.argv[0] in CLOSING:
            self.groups = max(0, self.groups - 1)
        self.groups += sum(word in OPENING for word in segment.argv[: first_word(segment.argv) + 1])
        after = "".join(self.segments[index + 1].before) if index + 1 < len(self.segments) else ""
        in_subshell = re.match(r"\|(?!\|)|&(?!&)", after) is not None
        return self.parens > 0 or self.groups > 0 or in_subshell or any(sign in operators for sign in ("&&", "|"))

    def _segment(self, index: int, segment: Segment) -> None:
        marks = [int(n) for token in segment.argv + segment.redirects for n in SUB_MARK.findall(token)]
        inner = self._substitutions(marks)
        hits, reads_stdin = classify(segment.argv, self.ctx, substituted=bool(marks))
        own = [Unit(tuple(segment.argv), hits)]
        for number, heredoc in _heredocs(segment, self.prepared.heredocs):
            texts, rest = heredoc_substitutions(heredoc.body)
            ran = [unit for text in texts for unit in nested_units(text, self.ctx.inner())]
            if number not in (segment.fed if reads_stdin else segment.fed[-1:]):
                inner += ran
                continue
            # A shell that reads the heredoc, itself or through a pipe, may show the same changes again.
            inner += self._hidden(heredoc, ran, rest)
            own += [] if reads_stdin else ran
        # What a segment holds shares its stdin: a substitution, or the body of a function defined on the line.
        reads_stdin = reads_stdin or any(unit.reads_stdin for unit in inner)
        if self.feeds.calls(index):
            reads_stdin = reads_stdin or any(unit.reads_stdin for unit in self.result)
        feed = self.feeds.into(index)
        own[0].reads_stdin = reads_stdin and feed is None
        for unit in inner:
            unit.reads_stdin = unit.reads_stdin and feed is None  # else it reads what the segment is fed
        self.printed[index] = own
        self.result += inner + own
        if not reads_stdin:
            return
        feed = self.feeds.replaced(index) if feed is None else feed
        if feed is not None:
            self._fed(index, feed)
        for operator, text in segment.overridden:
            if operator == "<<":  # zsh reads every heredoc, bash only the last
                body = self.feeds.body(text)
                shell = tuple(segment.argv)
                found = [Unit(shell, [shell])] if body is None else nested_units(body, self.ctx.fresh())
                self.result.extend(found)

    def _hidden(self, heredoc: Heredoc, units_found: list[Unit], rest: str) -> list[Unit]:
        """Take out the changes substituted into a heredoc that its text, judged as commands, does not show.

        The outer shell runs '$(…)' also where the shell that reads the heredoc sees a comment or quotes.
        """
        ran = _hits(units_found)
        if not ran:
            return []

        def judged(body: str) -> list[tuple[str, ...]]:
            text = _passed_on(Heredoc(body, quoted=False))
            found = _hits(nested_units(self.feeds.body(text) or text.replace(LIVE, ""), self.ctx.fresh()))
            return [hit for hit in found if hit in ran]

        shown = judged(heredoc.body)
        missing = len(ran) + len(judged(rest)) - len(shown)
        hidden = [hit for hit in ran if hit not in shown]
        hidden += [hit for hit in ran if hit in shown][: max(0, missing - len(hidden))]
        taken = []
        for unit in units_found:
            for hit in list(unit.hits):
                if hit in hidden:
                    hidden.remove(hit)
                    unit.hits.remove(hit)
                    taken.append(Unit(unit.argv, [hit]))
        return taken

    def _substitutions(self, marks: list[int]) -> list[Unit]:
        """The commands substituted into a segment, which run before it."""
        numbers = [n for n in dict.fromkeys(marks) if n not in self.judged and n < len(self.prepared.subs)]
        self.judged.update(numbers)
        return [unit for number in numbers for unit in _substitution(self.prepared, number, self.ctx)]

    def _fed(self, index: int, feed: Feed) -> None:
        """Judge what a segment's shell is fed; report the pipeline when the line does not show it."""
        if feed is UNSEEN:
            pipeline = self.feeds.pipeline(index)
            self.result.append(Unit(pipeline, [pipeline]))
        elif not feed.used:
            feed.used = True  # the first shell to read a text uses it up
            found = nested_units(feed.text, self.ctx.fresh())
            # Not off the segment that reads it: what that one carries itself runs as well.
            sources = feed.sources - {index}
            _drop_repeats(found, [self.printed.get(source, []) for source in sources])
            self.result.extend(found)


def _substitution(prepared: Prepared, number: int, line: _Context) -> list[Unit]:
    """The commands of a substitution, judged in the line's variables, which a subshell keeps."""
    found = nested_units(prepared.subs[number], line.inner())
    if number in prepared.sinks and any(unit.reads_stdin for unit in found):
        # '… > >(bash)': a shell runs what the command writes, which is not looked for.
        try:
            words = shlex.split(prepared.subs[number])
        except ValueError:
            words = [prepared.subs[number]]
        shell = (">(", *words, ")")
        return [*(Unit(unit.argv, unit.hits) for unit in found), Unit(shell, [shell])]
    return found


def _heredocs(segment: Segment, heredocs: list[Heredoc]) -> list[tuple[int, Heredoc]]:
    """The heredocs of a segment that are not quoted, by number: the shell runs what is substituted into them."""
    numbers = [int(n) for token in segment.redirects for n in HEREDOC_MARK.findall(token)]
    return [(n, heredocs[n]) for n in numbers if n < len(heredocs) and not heredocs[n].quoted]


def _hits(units_found: list[Unit]) -> list[tuple[str, ...]]:
    return [hit for unit in units_found for hit in unit.hits]


def _passed_on(heredoc: Heredoc) -> str:
    """A heredoc's body as the shell hands it over, with a mark at each '$' it expands."""
    if heredoc.quoted:
        return heredoc.body
    return re.sub(r"\\([\\$`])|\$", lambda match: match.group(1) or f"{LIVE}$", heredoc.body)


def _put_heredoc_in_place(segment: Segment, heredocs: list[Heredoc]) -> None:
    """Replace the mark a heredoc left in the segment's stdin by its body."""

    def body(redirect: tuple[str, str]) -> tuple[str, str]:
        mark = HEREDOC_MARK.fullmatch(redirect[1])
        if mark is None or int(mark.group(1)) >= len(heredocs):
            return redirect
        segment.fed.append(int(mark.group(1)))
        return ("<<", _passed_on(heredocs[int(mark.group(1))]))

    segment.overridden = [body(redirect) for redirect in segment.overridden]
    segment.stdin = body(segment.stdin) if segment.stdin else None


def _drop_repeats(found: list[Unit], sources: list[list[Unit]]) -> None:
    """Take a change off the command that printed it, once the shell that runs it has it: it ran once."""
    ran = [hit for unit in found for hit in unit.hits]
    for unit in itertools.chain.from_iterable(sources):
        kept = []
        for hit in unit.hits:
            if hit in ran:
                ran.remove(hit)
            else:
                kept.append(hit)
        if len(sources) == 1 and any(word.rsplit("/", 1)[-1] in ("echo", "printf") for word in unit.argv[:1]):
            # Guesses at what an argument could run, which can be spelt otherwise than the text it printed
            # ('umount /x\\n'). Each stands for one change that ran; one that did not is kept, to fail closed.
            guesses = min(len(kept), len(ran))
            del kept[:guesses], ran[:guesses]
        unit.hits = kept


def _forget_values(argv: list[str], variables: dict[str, tuple[str, ...]]) -> None:
    """After 'source' or 'eval', any variable may hold something the line does not show."""
    if {"source", ".", "eval"}.intersection(argv[first_word(argv) :][:1]):
        for name, values in variables.items():
            variables[name] = tuple(dict.fromkeys((*values, "$")))


def _assigned_name(word: str) -> str:
    """The variable that 'NAME=value', 'NAME+=value' or 'NAME[0]=value' sets."""
    return word.partition("=")[0].rstrip("+").split("[", 1)[0]


def _remember_assignments(argv: list[str], variables: dict[str, tuple[str, ...]], may_not_run: bool) -> None:
    """Record 'NAME=value' words that set a variable for the rest of the line (alone, or after export and the like).

    A variable keeps each value it may hold, with '$' for one the line does not show. No value is
    forgotten because of a condition: 'A=stop; test && A=start; systemctl $A web'.
    """
    words = argv[first_word(argv) :]
    program = [word for word in words if not ASSIGNMENT.match(word)]
    if program and program[0] not in SETS_VARIABLES and program[:2] != ["printf", "-v"]:
        program = []
    for name in program[1:]:
        if name in variables or name in KNOWN_FOLDERS:
            variables[name] = tuple(dict.fromkeys((*variables.get(name, ()), "$")))
    declares = bool(words) and words[0] in DECLARATIONS
    names = [word for word in words if ASSIGNMENT.match(word)]
    if not declares and len(names) != len(words):
        return  # 'A=stop systemctl …' sets it for that command only; a declaration may list bare names too
    for word in names:
        target, _sep, value = word.partition("=")
        name = _assigned_name(word)
        before = variables.get(name, ())
        values = tuple(old + value for old in before) or (value,) if target.endswith("+") else (value,)
        keeps = may_not_run or "[" in target
        # Not set before, it may still hold what the shell started with.
        known = tuple(dict.fromkeys((*(before or "$"), *values))) if keeps else values
        # One more than can be tried is enough: a command that uses it is then a change, whatever the values.
        variables[name] = known[: MAX_EXPANSIONS + 1]


def nested_units(text: str, ctx: _Context) -> list[Unit]:
    """units() for text found inside a command; text that does not parse is judged where a command could start."""
    if ctx.depth > MAX_DEPTH:
        return [Unit((text,), [(text,)])]
    found = units(text, ctx)
    if found is None:
        return [Unit((text,), [(text,)] if _text_fallback(text, anchored=True) else [])]
    return found


def is_mutation(command: str) -> bool:
    """Whether a shell command looks like it changes a system.

    Fails closed: a command too long to classify is a mutation, and one that
    cannot be parsed is judged by its whole text.
    """
    if not command.strip():
        return False
    if len(command) > MAX_CLASSIFY:
        return True
    found = units(command)
    if found is None:
        return _text_fallback(command, anchored=False)
    return any(unit.hits for unit in found)


def changes(command: str) -> list[tuple[tuple[str, ...], tuple[str, ...]]] | None:
    """The changes a line makes, each as (the command it is in, its own words); None if it cannot be told."""
    found = None if len(command) > MAX_CLASSIFY else units(command)
    if found is None:
        return None if is_mutation(command) else []
    return [(unit.argv, hit) for unit in found for hit in unit.hits]


def approval_call(argv: tuple[str, ...]) -> tuple[bool, str | None]:
    """Whether a simple command records an approval with audit.py, and the command it names if written literally."""
    words = list(argv)
    if words[:2] == ["uv", "run"]:
        words = words[2:]
    elif words and re.fullmatch(r"python3?(\.\d+)?", words[0]):
        words = words[1:]
    if not words or words[0].rsplit("/", 1)[-1] != "audit.py" or "record" not in words:
        return False, None
    if not any(
        (word == "--kind" and index + 1 < len(words) and words[index + 1] == "approval") or word == "--kind=approval"
        for index, word in enumerate(words)
    ):
        return False, None
    literal = None
    for index, word in enumerate(words):
        if word == "--command" and index + 1 < len(words):
            literal = words[index + 1]
        elif word.startswith("--command="):
            literal = word.split("=", 1)[1]
    if literal is not None and ("$" in literal or "\x00" in literal):
        literal = None  # the value was expanded by the shell; only the record holds it
    return True, literal
