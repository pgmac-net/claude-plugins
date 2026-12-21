"""Decide whether a shell command only reads, so the gateway may run it without asking (homelabia#656, ADR 0040).

Most approval requests in chat-driven incidents were for commands that change nothing but were asked about
because of their shape: `grep ... | head`, `cd DIR && grep ...`, `sed -n '1,80p' FILE` outside the working
directory. This module says whether one command line is such a read. It runs nothing.

It errs strict. It is a security boundary, and whenever it is not sure, the answer is "not read-only", which
becomes an approval request as before:

- The line is scanned the way a shell would, with its own quote handling, never shlex: anything a shell would
  expand or treat specially, and this scanner might read differently, is refused. That is every `$` and
  backtick (quoted or not), newlines, an unquoted backslash, braces, parentheses, `!`, `#`, a `~` other than
  `~/` at the start of a word, and `&` other than `&&`.
- Operators: `|`, `||`, `&&` and `;`, between simple commands that each pass. `cd DIR` may come first, and
  later relative paths resolve from it. Redirects: only `2>&1`, and `>`, `1>` or `2>` to /dev/null.
- Every simple command must start with a program in PROGRAMS, by its bare name, and pass that program's
  option rules. A program not listed is not read-only. A site cannot add to the list.
- Every argument that is not an option, and the value of an option (`--file=X`, `-fX`), is taken as a path,
  made absolute, resolved through symlinks and checked against the Read deny rules (tool_policy.read_problem).
  A program that reads a tree (`grep -r`, `ls -R`, `du`, `git`) is checked recursively.
- An unquoted glob may sit only in the last part of a path. It is expanded when the command is judged, and
  every match is checked.
"""

from __future__ import annotations

import glob
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import tool_policy

# Characters refused anywhere in the line, quoted or not: expansion and line structure.
ANYWHERE = re.compile(r"[$`\n\r\x00]")
# Refused outside quotes: what a shell would treat specially and this scanner does not model.
UNQUOTED = frozenset("\\{}()!#")
GLOB = frozenset("*?[")
OPERATORS = ("||", "&&", "|", ";")
DEV_NULL = "/dev/null"


@dataclass(frozen=True)
class Verdict:
    read_only: bool
    reason: str


@dataclass
class Word:
    text: str = ""
    glob: bool = False  # an unquoted *, ? or [ is in it
    quoted: bool = False  # some part of it was quoted


class Refused(ValueError):
    """The line cannot be shown to be read-only; the message says why."""


# --- scanning -----------------------------------------------------------------


@dataclass
class _Scan:  # pylint: disable=too-many-instance-attributes
    line: str
    pos: int = 0
    word: Word | None = None
    words: list[Word] = field(default_factory=list)
    segments: list[list[Word]] = field(default_factory=list)
    operators: list[str] = field(default_factory=list)

    def peek(self, offset: int = 0) -> str:
        index = self.pos + offset
        return self.line[index] if index < len(self.line) else ""

    def current(self) -> Word:
        if self.word is None:
            self.word = Word()
        return self.word

    def end_word(self) -> None:
        if self.word is not None:
            self.words.append(self.word)
            self.word = None

    def end_segment(self, operator: str) -> None:
        self.end_word()
        if not self.words:
            raise Refused(f"'{operator}' has no command before it")
        self.segments.append(self.words)
        self.words = []
        self.operators.append(operator)


def split(line: str) -> list[list[Word]]:
    """The simple commands of a line, as words. Raises Refused for anything outside the shapes allowed."""
    if ANYWHERE.search(line):
        raise Refused("expansion ($ or a backtick) or a line break needs approval")
    scan = _Scan(line)
    while scan.pos < len(line):
        char = line[scan.pos]
        if char in " \t":
            scan.end_word()
        elif char == "'":
            _single(scan)
        elif char == '"':
            _double(scan)
        elif char in "|&;":
            _operator(scan, char)
            continue
        elif char in "<>":
            _redirect(scan)
            continue
        elif char in UNQUOTED:
            raise Refused(f"an unquoted '{char}' needs approval")
        elif char == "~":
            _tilde(scan)
        else:
            word = scan.current()
            word.text += char
            word.glob = word.glob or char in GLOB
        scan.pos += 1
    scan.end_word()
    if not scan.words:
        raise Refused("the line ends with an operator" if scan.segments else "an empty command")
    scan.segments.append(scan.words)
    return scan.segments


def _single(scan: _Scan) -> None:
    end = scan.line.find("'", scan.pos + 1)
    if end < 0:
        raise Refused("an unterminated quote")
    word = scan.current()
    word.text += scan.line[scan.pos + 1 : end]
    word.quoted = True
    scan.pos = end


def _double(scan: _Scan) -> None:
    word = scan.current()
    word.quoted = True
    scan.pos += 1
    while scan.pos < len(scan.line):
        char = scan.line[scan.pos]
        if char == '"':
            return
        if char == "\\" and scan.peek(1) in ('"', "\\"):
            scan.pos += 1
            char = scan.line[scan.pos]
        word.text += char
        scan.pos += 1
    raise Refused("an unterminated quote")


def _operator(scan: _Scan, char: str) -> None:
    pair = char + scan.peek(1)
    if pair in ("||", "&&"):
        scan.end_segment(pair)
        scan.pos += 2
    elif char == "|" and scan.peek(1) != "&":
        scan.end_segment("|")
        scan.pos += 1
    elif char == ";" and scan.peek(1) != ";":
        scan.end_segment(";")
        scan.pos += 1
    else:
        raise Refused(f"'{pair.strip()}' needs approval: only |, ||, && and ; join commands")


def _redirect(scan: _Scan) -> None:
    """Only 2>&1, and >, 1> or 2> to /dev/null. The fd digits are the word just before, with nothing between."""
    char = scan.line[scan.pos]
    fd = ""
    if scan.word is not None:
        if scan.word.quoted or scan.word.text not in ("1", "2"):
            raise Refused("a redirect needs approval unless it is 2>&1 or to /dev/null")
        fd, scan.word = scan.word.text, None
    if char == "<" or scan.peek(1) == ">":
        raise Refused("input redirects and appends need approval")
    if scan.peek(1) == "&":
        if fd != "2" or scan.peek(2) != "1" or scan.peek(3) not in ("", " ", "\t", "|", ";", "&"):
            raise Refused("only 2>&1 may duplicate a descriptor")
        scan.pos += 3
        return
    scan.pos += 1
    while scan.peek() in (" ", "\t"):
        scan.pos += 1
    start = scan.pos
    while scan.peek() not in ("", " ", "\t", "|", ";", "&", "<", ">"):
        scan.pos += 1
    if scan.line[start : scan.pos] != DEV_NULL:
        raise Refused("a redirect to a file needs approval; only /dev/null is allowed")


def _tilde(scan: _Scan) -> None:
    """'~' only as the start of '~/...' or a whole '~': a shell expands '~name' to another user's home."""
    starts = scan.word is None
    following = scan.peek(1)
    if not starts or following not in ("/", "", " ", "\t", "|", ";", "&"):
        raise Refused("'~' is allowed only as ~/ at the start of a path")
    scan.current().text += "~"


# --- program rules ------------------------------------------------------------


@dataclass(frozen=True)
class Spec:
    """How one program is judged: its option rules, whether its arguments are paths, whether it reads trees."""

    check: Callable[[list[str]], str | None] = lambda _args: None
    paths: bool = True
    recursive: Callable[[list[str]], bool] = lambda _args: False


def _short(args: list[str]) -> list[str]:
    """The short-option clusters ('-rn'), before any '--'."""
    found = []
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
            found.append(arg[1:])
    return found


def _long(args: list[str]) -> list[str]:
    """The long options ('--recursive', '--file=x'), before any '--'."""
    found = []
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("--"):
            found.append(arg[2:].split("=", 1)[0])
    return found


def _refusing(letters: str = "", longs: tuple[str, ...] = (), why: str = "") -> Callable[[list[str]], str | None]:
    """A check that refuses some short-option letters and long-option prefixes."""

    def check(args: list[str]) -> str | None:
        for cluster in _short(args):
            if not cluster.isdigit() and any(letter in cluster for letter in letters):
                return why
        for name in _long(args):
            if any(name.startswith(prefix) for prefix in longs):
                return why
        return None

    return check


def _has(letters: str, longs: tuple[str, ...]) -> Callable[[list[str]], bool]:
    def test(args: list[str]) -> bool:
        return any(any(letter in cluster for letter in letters) for cluster in _short(args)) or any(
            name in longs for name in _long(args)
        )

    return test


def _always(_args: list[str]) -> bool:
    return True


HOSTNAME_OPTIONS = frozenset(
    {"-s", "-f", "-i", "-I", "-d", "-A", "-a", "--short", "--fqdn", "--long", "--domain", "--ip-address"}
    | {"--all-ip-addresses", "--all-fqdns", "--alias"}
)


def _hostname(args: list[str]) -> str | None:
    return None if all(arg in HOSTNAME_OPTIONS for arg in args) else "hostname with an argument sets the name"


PS_VALUE_LETTERS = frozenset("oOpqUuGgCtk")
PS_VALUE_LONG = frozenset({"--sort", "--pid", "--format", "--user", "--group", "--ppid", "--tty"})
PS_BSD = re.compile(r"^[auxwflhrjsv]+$|^[0-9,]+$")


def _ps(args: list[str]) -> str | None:
    """BSD-style 'e' prints each process's environment, the gateway's secrets among them.

    A dash option whose last letter takes a value ('-o', '-eo') takes the next word, which is a format or a
    list and is not read as BSD options.
    """
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg in PS_VALUE_LONG or (arg.startswith("-") and not arg.startswith("--") and arg[-1:] in PS_VALUE_LETTERS):
            skip = True
        elif not arg.startswith("-") and not PS_BSD.match(arg):
            return "ps with a BSD option other than a, u, x, w, f, l, h, r, j, s or v needs approval"
    return None


UNIQ_VALUE_OPTIONS = frozenset({"-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars"})


def _uniq(args: list[str]) -> str | None:
    """A second file argument is where uniq writes."""
    files, skip, ended = 0, False, False
    for arg in args:
        if skip:
            skip = False
        elif not ended and arg == "--":
            ended = True
        elif not ended and arg in UNIQ_VALUE_OPTIONS:
            skip = True
        elif ended or not arg.startswith("-") or arg == "-":
            files += 1
    return "uniq with two files writes the second" if files > 1 else None


SED_OPTION_LETTERS = frozenset("nErsuz")
SED_LONG = frozenset({"quiet", "silent", "regexp-extended", "separate", "unbuffered", "null-data", "posix", "debug"})
_ADDRESS = r"(?:[0-9]+|/(?:[^/\\]|\\.)*/I?)"
SED_SCRIPT = re.compile(rf"^(?:{_ADDRESS}(?:,{_ADDRESS})?)?[pq](?:;(?:{_ADDRESS}(?:,{_ADDRESS})?)?[pq])*$")


@dataclass
class _Sed:
    scripts: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    quiet: bool = False


def _sed_long(arg: str, sed: _Sed) -> str | None:
    name, _, value = arg[2:].partition("=")
    if name == "expression":
        sed.scripts.append(value)
    elif name not in SED_LONG:
        return f"sed --{name} needs approval"
    sed.quiet = sed.quiet or name in ("quiet", "silent")
    return None


def _sed_short(args: list[str], index: int, sed: _Sed) -> tuple[int, str | None]:
    """Read one short-option cluster at index; returns the index of its last word, and why it is refused."""
    cluster = args[index][1:]
    for at, letter in enumerate(cluster):
        if letter == "e":
            rest = cluster[at + 1 :]
            if not rest:
                index += 1
                rest = args[index] if index < len(args) else ""
            sed.scripts.append(rest)
            return index, None
        if letter not in SED_OPTION_LETTERS:
            return index, f"sed -{letter} needs approval: only -n with print commands is read-only"
        sed.quiet = sed.quiet or letter == "n"
    return index, None


def sed_scripts(args: list[str]) -> tuple[list[str], list[str], str | None]:
    """(scripts, files, why it is refused) for a sed call. Only -n with print or quit commands is read-only."""
    sed, index, ended = _Sed(), 0, False
    while index < len(args):
        arg, problem = args[index], None
        if ended or arg == "-" or not arg.startswith("-"):
            sed.files.append(arg)
        elif arg == "--":
            ended = True
        elif arg.startswith("--"):
            problem = _sed_long(arg, sed)
        else:
            index, problem = _sed_short(args, index, sed)
        if problem:
            return [], [], problem
        index += 1
    if not sed.scripts:
        if not sed.files:
            return [], [], "sed needs a script"
        sed.scripts, sed.files = [sed.files[0]], sed.files[1:]
    if not sed.quiet:
        return [], [], "sed without -n prints its input, which is read-only, but only -n is accepted"
    if not all(SED_SCRIPT.match(script) for script in sed.scripts):
        return [], [], "a sed script may only print lines (N,Mp, /re/p) or quit"
    return sed.scripts, sed.files, None


def _sed(args: list[str]) -> str | None:
    return sed_scripts(args)[2]


SYSTEMCTL_VERBS = frozenset({"status", "cat", "list-timers", "list-units", "is-active", "is-enabled", "is-failed"})
SYSTEMCTL_OPTIONS = re.compile(
    r"^(?:--no-pager|--all|-a|-l|--full|--plain|--no-legend|-q|--quiet|--type=[a-z,]+|--state=[a-z,]+"
    r"|--lines=[0-9]+|-n[0-9]*|[0-9]+)$"
)


def _systemctl(args: list[str]) -> str | None:
    verbs = [arg for arg in args if not arg.startswith("-") and not arg.isdigit()]
    if not verbs or verbs[0] not in SYSTEMCTL_VERBS:
        return f"systemctl may only {', '.join(sorted(SYSTEMCTL_VERBS))}"
    if any(arg.startswith("-") and not SYSTEMCTL_OPTIONS.match(arg) for arg in args):
        return "a systemctl option outside the read-only set needs approval (no --host, --machine or --user)"
    return None


GIT_VERBS = frozenset({"log", "show", "status", "diff", "rev-parse"})
GIT_REFUSED = ("--output", "--no-index", "--ext-diff", "--exec-path", "--git-dir", "--work-tree", "--upload-pack")


def git_parts(args: list[str]) -> tuple[str | None, list[str], str | None]:
    """(the -C directory, the arguments after the verb, why it is refused) for a git call."""
    directory, index = None, 0
    while index < len(args) and args[index].startswith("-"):
        if args[index] == "-C" and index + 1 < len(args) and directory is None:
            directory, index = args[index + 1], index + 2
        elif args[index] == "--no-pager":
            index += 1
        else:
            return None, [], f"git {args[index]} before the command needs approval (only -C and --no-pager)"
    if index >= len(args) or args[index] not in GIT_VERBS:
        return None, [], f"git may only {', '.join(sorted(GIT_VERBS))}"
    rest = args[index + 1 :]
    for arg in rest:
        if arg.startswith(GIT_REFUSED) or arg == "-c":
            return None, [], f"git {arg.split('=', 1)[0]} needs approval"
    return directory, rest, None


def _git(args: list[str]) -> str | None:
    return git_parts(args)[2]


PROGRAMS: dict[str, Spec] = {
    **dict.fromkeys(
        ("cat", "nl", "wc", "cut", "tr", "column", "stat", "lsblk", "df", "free", "uptime", "id", "whoami", "head"),
        Spec(),
    ),
    "tail": Spec(_refusing("fF", ("follow", "retry", "pid"), "tail -f never ends; read a fixed number of lines")),
    "grep": Spec(recursive=_has("rR", ("recursive", "dereference-recursive"))),
    "ls": Spec(recursive=_has("R", ("recursive",))),
    "du": Spec(recursive=_always),
    "diff": Spec(recursive=_has("r", ("recursive",))),
    "file": Spec(_refusing("C", ("compile",), "file -C writes a magic file")),
    "date": Spec(_refusing("s", ("set",), "date -s sets the clock")),
    "hostname": Spec(_hostname),
    "ps": Spec(_ps, paths=False),
    "sort": Spec(_refusing("oT", ("output", "temporary-directory", "compress-program"), "sort -o or -T writes files")),
    "uniq": Spec(_uniq),
    "sed": Spec(_sed),
    "systemctl": Spec(_systemctl, paths=False),
    "git": Spec(_git, recursive=_always),
    "echo": Spec(paths=False),
    "printf": Spec(paths=False),
}


# --- paths --------------------------------------------------------------------


def _candidates(word: Word, ended: bool) -> list[str]:
    """The parts of a word that may name a file: a non-option, or an option's value."""
    text = word.text
    if ended or not text.startswith("-") or text == "-":
        return [] if text == "-" else [text]
    if text.startswith("--"):
        _name, eq, value = text.partition("=")
        return [value] if eq and value else []
    return [text[2:]] if len(text) > 2 else []


def _home(raw: str, home: Path) -> str:
    """'~' and '~/x' from the policy's home, which is what the deny rules are written against."""
    return str(home) + raw[1:] if raw == "~" or raw.startswith("~/") else raw


def _resolve(raw: str, base: Path, home: Path) -> Path:
    path = Path(_home(raw, home))
    return Path(os.path.realpath(path if path.is_absolute() else base / path))


def _check_path(policy: tool_policy.Policy, raw: str, globbed: bool, base: Path, recursive: bool) -> str | None:
    if globbed:
        head = os.path.dirname(raw)
        if any(char in GLOB for char in head):
            return "a glob is allowed only in the last part of a path"
        pattern = _home(raw, policy.home)
        matches = glob.glob(pattern if os.path.isabs(pattern) else str(base / pattern), include_hidden=True)
        targets = [_resolve(match, base, policy.home) for match in matches] + [_resolve(head or ".", base, policy.home)]
    else:
        targets = [_resolve(raw, base, policy.home)]
    for target in targets:
        # A device can stall the turn for good (/dev/zero, /dev/tty), as tail -f would.
        if target.parts[:2] == ("/", "dev") and str(target) != DEV_NULL:
            return f"{target}: reading a device needs approval"
        problem = tool_policy.read_problem(policy, target, recursive)
        if problem:
            return f"{target}: {problem}"
    return None


def _check_words(policy: tool_policy.Policy, words: list[Word], base: Path, recursive: bool) -> str | None:
    ended = False
    for word in words:
        if not ended and word.text == "--":
            ended = True
            continue
        for raw in _candidates(word, ended):
            problem = _check_path(policy, raw, word.glob, base, recursive)
            if problem:
                return problem
    return None


# --- the judge ----------------------------------------------------------------


def _segment(policy: tool_policy.Policy, words: list[Word], base: Path) -> str | None:
    """Why one simple command is not read-only, or None."""
    name = words[0]
    if name.quoted or name.glob or name.text not in PROGRAMS:
        return f"'{name.text}' is not on the read-only list"
    spec = PROGRAMS[name.text]
    args = [word.text for word in words[1:]]
    problem = spec.check(args)
    if problem:
        return problem
    rest = words[1:]
    if name.text == "git":
        # git reads the whole work tree: the tree is checked, and its paths resolve from -C.
        directory, after, _why = git_parts(args)
        target = base if directory is None else _resolve(directory, base, policy.home)
        problem = tool_policy.read_problem(policy, target, recursive=True)
        if problem:
            return f"{target}: {problem}"
        base, rest = target, rest[len(rest) - len(after) :]
    if not spec.paths:
        return None
    return _check_words(policy, rest, base, spec.recursive(args))


def judge(command: str, policy: tool_policy.Policy, cwd: Path) -> Verdict:
    """Whether command only reads, and so may run without an approval; the reason says which rule decided."""
    try:
        segments = split(command)
    except Refused as why:
        return Verdict(False, str(why))
    base = Path(os.path.realpath(cwd))
    names = []
    for position, words in enumerate(segments):
        if words[0].text == "cd" and not words[0].quoted:
            if position != 0 or len(words) != 2 or words[1].glob or words[1].text == "-":
                return Verdict(False, "cd is allowed only first, with one directory")
            target = _resolve(words[1].text, base, policy.home)
            problem = tool_policy.read_problem(policy, target)
            if problem:
                return Verdict(False, f"{target}: {problem}")
            base = target
            names.append("cd")
            continue
        problem = _segment(policy, words, base)
        if problem:
            return Verdict(False, problem)
        names.append(words[0].text)
    return Verdict(True, "read-only: " + ", ".join(names))
