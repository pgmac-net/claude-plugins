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
- Options are read as the program itself reads them, from its entry in GETOPT. An option that is not listed there
  asks, and so does an abbreviated one. The options that name a file are marked, and that file is checked.
- Every argument that is not an option, and the value of an option (`--file=X`, `-fX`), is taken as a path,
  made absolute, resolved through symlinks and checked against the Read deny rules (tool_policy.read_problem).
  A program that reads a tree (`grep -r`, `ls -R`, `du`, `git`) is checked recursively.
- An unquoted glob may stand only for files: `*` or `?`, never `[`, in the last part of an operand the table says is
  a file, after a character that cannot begin an option. It asks if a name it could match, now or later, is denied,
  and what it matches now is resolved and checked too.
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


# --- options ------------------------------------------------------------------

# Each program's options that only read: the short ones as getopt writes them, then the long ones. ':' or '=' takes a
# value, '@' or '=@' a value that names a file to read, and '?' may have a value joined to it. What is left out asks:
# an option that writes, runs a program, never ends, reads the names of files from a file or follows links through a
# tree, and any newer one.
GETOPT: dict[str, tuple[str, str]] = {
    "cat": (
        "AbeEnstTuv",
        "show-all number-nonblank show-ends number squeeze-blank show-tabs show-nonprinting",
    ),
    "nl": (
        "b:d:f:h:i:l:n:ps:v:w:",
        "body-numbering= section-delimiter= footer-numbering= header-numbering= line-increment= join-blank-lines= "
        "number-format= no-renumber number-separator= starting-line-number= number-width=",
    ),
    "cut": (
        "b:c:d:f:nsz",
        "bytes= characters= delimiter= fields= only-delimited output-delimiter= complement zero-terminated",
    ),
    "tr": ("cCdst", "complement delete squeeze-repeats truncate-set1"),
    "column": (
        "tn:O:N:l:E:dmeH:R:T:W:LJc:o:s:x",
        "table table-name= table-order= table-columns= table-columns-limit= table-noextreme= table-noheadings "
        "table-maxout table-header-repeat table-hide= table-right= table-truncate= table-wrap= keep-empty-lines json "
        "output-width= output-separator= separator= fillrows",
    ),
    "stat": ("Lftc:", "dereference file-system terse format= printf="),
    "lsblk": (
        "ADJMOPSNabde:fI:ilmno:prstw:x:z",
        "noempty discard json merge output-all pairs scsi nvme all bytes nodeps exclude= fs include= ascii list perms "
        "noheadings output= paths raw inverse topology width= sort= zoned",
    ),
    "df": (
        "aB:hHiklPt:Tx:v",
        "all block-size= human-readable si inodes local no-sync output portability total type= print-type "
        "exclude-type=",
    ),
    "free": ("bkmghlLtvw", "bytes kilo mega giga tera kibi mebi gibi tebi human si lohi line total committed wide"),
    "uptime": ("ps", "pretty since"),
    "id": ("agGnruzZ", "user group groups name real zero context"),
    "whoami": ("", ""),
    "head": ("c:n:qvz", "bytes= lines= quiet silent verbose zero-terminated"),
    "tail": ("c:n:qvz", "bytes= lines= quiet silent verbose zero-terminated"),
    "grep": (
        "EFGPe:f@iywxzsvm:bnHhoqaId:D:rLlcTZA:B:C:U",
        "extended-regexp fixed-strings basic-regexp perl-regexp regexp= file=@ ignore-case no-ignore-case word-regexp "
        "line-regexp null-data no-messages invert-match max-count= byte-offset line-number line-buffered with-filename "
        "no-filename label= only-matching quiet silent binary-files= text directories= devices= recursive "
        "include= exclude= exclude-from=@ exclude-dir= files-without-match files-with-matches "
        "count initial-tab null before-context= after-context= context= group-separator= no-group-separator color "
        "colour binary",
    ),
    "ls": (
        "aAbBcCdDfFgGhHiI:klmnNopqQrRsStT:uUvw:xXZ1",
        "all almost-all author escape block-size= color directory dired classify file-type format= "
        "full-time no-group group-directories-first human-readable si dereference-command-line hide= hyperlink "
        "indicator-style= inode ignore= kibibytes numeric-uid-gid literal "
        "show-control-chars quote-name quoting-style= reverse recursive size sort= time= time-style= tabsize= width= "
        "context zero",
    ),
    "du": (
        "0aB:bcd:DhHklmPsSt:xX@",
        "null all apparent-size block-size= bytes total max-depth= dereference-args human-readable inodes count-links "
        "no-dereference separate-dirs summarize si threshold= one-file-system exclude= exclude-from=@ "
        "time-style=",
    ),
    "wc": ("clLmw", "bytes chars lines max-line-length words total="),
    "diff": (
        "qscC:uU:enyW:pF:tTrNx:X@S:iEZbwBI:ad",
        "normal brief report-identical-files context unified ed rcs side-by-side width= left-column "
        "suppress-common-lines show-c-function show-function-line= label= expand-tabs initial-tab tabsize= recursive "
        "no-dereference new-file unidirectional-new-file ignore-file-name-case exclude= exclude-from=@ starting-file= "
        "from-file=@ to-file=@ ignore-case ignore-tab-expansion ignore-trailing-space ignore-space-change "
        "ignore-all-space ignore-blank-lines ignore-matching-lines= text strip-trailing-cr minimal color",
    ),
    "file": (
        "be:F:iklhLnNr0",
        "brief exclude= separator= mime mime-type mime-encoding extension keep-going dereference no-dereference "
        "no-buffer no-pad raw print0",
    ),
    "date": ("d:f@I?r@Ru", "date= file=@ iso-8601 rfc-email rfc-3339= reference=@ universal utc debug"),
    "sort": (
        "bcCdfghik:mMnrRsS:t:uVz",
        "ignore-leading-blanks dictionary-order ignore-case general-numeric-sort ignore-nonprinting month-sort "
        "human-numeric-sort numeric-sort random-sort reverse sort= version-sort check merge key= stable buffer-size= "
        "field-separator= parallel= unique zero-terminated",
    ),
    "uniq": (
        "cdDif:s:uw:z",
        "count repeated all-repeated group skip-fields= ignore-case skip-chars= unique check-chars= zero-terminated",
    ),
}
# The programs that take a count as an option by itself ('-20').
COUNTS = frozenset({"head", "tail", "grep", "diff"})


@dataclass
class Call:
    """One program's arguments, read as it reads them. Every rule about them starts from this reading."""

    options: set[str] = field(default_factory=set)
    files: list[str] = field(default_factory=list)  # the values of options that name a file
    joined: list[str] = field(default_factory=list)  # other values, joined to a short option ('-d:')
    values: list[str] = field(default_factory=list)  # other values, a word of their own or after '='
    operands: list[str] = field(default_factory=list)
    places: list[int] = field(default_factory=list)  # where each operand stands among the arguments


def _long_option(program: str, text: str, call: Call) -> str:
    """Note one '--name[=value]'; returns the kind of value its next word is ('' for none)."""
    name, eq, value = text.partition("=")
    kinds = {}
    for spec in GETOPT[program][1].split():
        known, takes, mark = spec.partition("=")
        kinds[known] = (mark or ":") if takes else ""
    if name not in kinds:
        raise Refused(f"{program} --{name} needs approval: not on its list of options that only read")
    call.options.add(name)
    if eq:
        (call.files if kinds[name] == "@" else call.values).append(value)
    return "" if eq else kinds[name]


def _short_options(program: str, cluster: str, call: Call) -> str:
    """Note one cluster of short options, letter by letter; returns the kind of value its next word is."""
    letters = GETOPT[program][0]
    for index, letter in enumerate(cluster):
        at = letters.find(letter) if letter not in ":@?" else -1
        if at < 0:
            raise Refused(f"{program} -{letter} needs approval: not on its list of options that only read")
        call.options.add(letter)
        kind = letters[at + 1 : at + 2]
        if kind and kind in ":@?":
            rest = cluster[index + 1 :]
            if rest:
                (call.files if kind == "@" else call.joined).append(rest)
            return "" if rest or kind == "?" else kind
    return ""


def getopt(program: str, args: list[str]) -> Call:
    """The options, option files and operands of a call. Raises Refused for an option GETOPT does not list."""
    call, pending, ended = Call(), "", False
    for place, arg in enumerate(args):
        if pending:
            (call.files if pending == "@" else call.values).append(arg)
            pending = ""
        elif ended or arg == "-" or not arg.startswith("-"):
            call.operands.append(arg)
            call.places.append(place)
        elif arg == "--":
            ended = True
        elif arg.startswith("--"):
            pending = "" if arg in ("--help", "--version") else _long_option(program, arg[2:], call)
        elif not (program in COUNTS and arg[1:].isdecimal()):
            pending = _short_options(program, arg[1:], call)
    if pending:
        raise Refused(f"{program} ends with an option that needs a value")
    if program == "grep" and not call.options & {"e", "f", "regexp", "file"}:
        call.operands, call.places = call.operands[1:], call.places[1:]
    return call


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


def _abbreviates(name: str, full: str) -> bool:
    """Whether long option name is full: GNU getopt takes any prefix that is not ambiguous, so '--out' is '--output'."""
    return bool(name) and (full.startswith(name) or name.startswith(full))


def _refusing(letters: str = "", longs: tuple[str, ...] = (), why: str = "") -> Callable[[list[str]], str | None]:
    """A check that refuses some short-option letters and long-option prefixes."""

    def check(args: list[str]) -> str | None:
        for cluster in _short(args):
            if not cluster.isdigit() and any(letter in cluster for letter in letters):
                return why
        for name in _long(args):
            if any(_abbreviates(name, refused) for refused in longs):
                return why
        return None

    return check


def _has(letters: str, longs: tuple[str, ...]) -> Callable[[list[str]], bool]:
    def test(args: list[str]) -> bool:
        return any(any(letter in cluster for letter in letters) for cluster in _short(args)) or any(
            _abbreviates(name, full) for name in _long(args) for full in longs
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


def _date(args: list[str]) -> str | None:
    """An operand that is not a +format sets the clock, as -s does."""
    problem = _refusing("s", ("set",), "date -s sets the clock")(args)
    if problem or all(operand.startswith("+") for operand in getopt("date", args).operands):
        return problem
    return "date with an operand that is not a +format sets the clock"


# Text, %% and conversions that only print. Any other can do more: one of them assigns to a variable of the shell.
_FLAGS = r"[-+ #0]*[0-9]*(?:\.[0-9]*)?"
PRINTF_FORMAT = re.compile(rf"(?:[^%]|%%|%{_FLAGS}[sdiuxXofFeEgGcbq])*")
PRINTF_TEXT = re.compile(rf"(?:[^%]|%%|%{_FLAGS}[scbq])*")
NUMBER = re.compile(r"[-+]?[0-9]*(?:\.[0-9]+)?")


def _printf(args: list[str]) -> str | None:
    """printf is the shell's own, and can set a variable, HOME among them, that later commands would read."""
    if not args or args[0].startswith("-") or not PRINTF_FORMAT.fullmatch(args[0]):
        return "printf may only take a format of plain text and conversions that print"
    if not PRINTF_TEXT.fullmatch(args[0]) and not all(NUMBER.fullmatch(arg) for arg in args[1:]):
        # Some shells work out a number's argument as an expression, which can assign.
        return "printf with a number conversion may only take plain numbers"
    return None


PS_VALUE_LETTERS = frozenset("oOpqUuGgCtk")
PS_VALUE_LONG = frozenset({"--sort", "--pid", "--format", "--user", "--group", "--ppid", "--tty"})
PS_BSD = re.compile(r"^[auxwflhrjsv]+$|^[0-9,]+$")


def _ps_takes_next(arg: str) -> bool:
    """Whether arg's value is the next word. In '-p1o' the value of -p is '1o', so the next word is an option."""
    if arg in PS_VALUE_LONG:
        return True
    if not arg.startswith("-") or arg.startswith("--"):
        return False
    letters = arg[1:]
    for index, letter in enumerate(letters):
        if letter in PS_VALUE_LETTERS:
            return index == len(letters) - 1
        if not letter.isalpha():
            return False
    return False


def _ps(args: list[str]) -> str | None:
    """BSD-style 'e' prints each process's environment, the gateway's secrets among them.

    A dash option whose last letter takes a value ('-o', '-eo') takes the next word, which is a format or a
    list and is not read as BSD options.
    """
    if any("environ" in arg.lower() for arg in args):
        return "ps can print a process's environment"
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if _ps_takes_next(arg):
            skip = True
        elif not arg.startswith("-") and not PS_BSD.match(arg):
            return "ps with a BSD option other than a, u, x, w, f, l, h, r, j, s or v needs approval"
    return None


UNIQ_CLUSTER = re.compile(r"-[A-Za-z]+[fsw]")


def _uniq(args: list[str]) -> str | None:
    """A second file argument is where uniq writes."""
    if any(UNIQ_CLUSTER.fullmatch(arg) for arg in args):
        return "uniq's -f, -s and -w need a dash of their own"
    return "uniq with two files writes the second" if len(getopt("uniq", args).operands) > 1 else None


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
# The options that only read. Any other asks.
GIT_SHORT = re.compile(r"-(?:[0-9]+|[abiEFpqRrstuwz]+|n[0-9]*|U[0-9]+|[SG].*|[MC][0-9]*%?)")
GIT_LONG = frozenset(
    (
        "abbrev abbrev-commit abbrev-ref after ahead-behind all all-match ancestry-path author before boundary branch "
        "branches cached check cherry cherry-mark cherry-pick color color-words committer compact-summary count "
        "cumulative date date-order decorate diff-algorithm diff-filter dirstat exclude exit-code extended-regexp "
        "find-copies find-renames first-parent fixed-strings follow format full-history full-index function-context "
        "glob graph grep histogram ignore-all-space ignore-blank-lines ignore-space-at-eol ignore-space-change "
        "ignore-submodules ignored invert-grep is-bare-repository is-inside-work-tree left-only left-right long "
        "max-count max-parents merge-base merges min-parents minimal name-only name-status no-abbrev no-abbrev-commit "
        "no-color no-decorate no-ext-diff no-merges no-patch no-prefix no-renames no-textconv no-walk not numstat "
        "oneline patch patch-with-stat patience pickaxe-all pickaxe-regex porcelain pretty quiet raw "
        "regexp-ignore-case relative-date remotes reverse right-only short shortstat show-current show-prefix "
        "show-stash show-toplevel simplify-by-decoration simplify-merges since skip source staged stat submodule "
        "summary symbolic-full-name tags text topo-order unified until untracked-files verify walk-reflogs word-diff"
    ).split()
)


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
        name = arg.split("=", 1)[0]
        abbreviated = name.startswith("--") and len(name) > 2 and any(_abbreviates(name, r) for r in GIT_REFUSED)
        if arg.startswith(GIT_REFUSED) or abbreviated or arg == "-c":
            return None, [], f"git {name} needs approval"
        if arg.startswith("-") and arg != "--" and name[2:] not in GIT_LONG and not GIT_SHORT.fullmatch(arg):
            return None, [], f"git {name} needs approval: not on the list of options that only read"
        if ":" in arg and not arg.startswith("-"):
            return None, [], "git <revision>:<path> reads a file from history, which no path check sees; needs approval"
    return directory, rest, None


def _git(args: list[str]) -> str | None:
    return git_parts(args)[2]


FILES_FROM = "--files0-from reads the names of the files to read where no path check sees them"

PROGRAMS: dict[str, Spec] = {
    **dict.fromkeys(
        ("cat", "nl", "cut", "tr", "column", "stat", "lsblk", "df", "free", "uptime", "id", "whoami", "head"),
        Spec(),
    ),
    "tail": Spec(_refusing("fF", ("follow", "retry", "pid"), "tail -f never ends; read a fixed number of lines")),
    # grep -d recurse, --directories=recurse and every abbreviation of --recursive read a tree, so it always counts.
    "grep": Spec(recursive=_always),
    "ls": Spec(recursive=lambda args: _recurses("ls", args)),
    # --files0-from reads the names to read from a file, or from a pipe, where no path check sees them.
    "du": Spec(_refusing("", ("files0-from",), FILES_FROM), recursive=_always),
    "wc": Spec(_refusing("", ("files0-from",), FILES_FROM)),
    "diff": Spec(recursive=_always),
    "file": Spec(_refusing("Cf", ("compile", "files-from"), "file -C writes a magic file; -f reads names from a file")),
    "date": Spec(_date),
    "hostname": Spec(_hostname),
    "ps": Spec(_ps, paths=False),
    "sort": Spec(
        _refusing(
            "oT",
            ("output", "temporary-directory", "compress-program", "files0-from"),
            "sort -o or -T writes files, --compress-program runs one, --files0-from reads names no check sees",
        )
    ),
    "uniq": Spec(_uniq),
    "sed": Spec(_sed),
    "systemctl": Spec(_systemctl, paths=False),
    "git": Spec(_git, recursive=_always),
    "echo": Spec(paths=False),
    "printf": Spec(_printf, paths=False),
}
# The programs whose operands are files, so that a glob may stand for some of them.
GLOB_PROGRAMS = frozenset(
    {"cat", "nl", "cut", "column", "stat", "head", "tail", "grep", "ls", "wc", "diff", "file", "sort", "du"}
)


# --- operands -----------------------------------------------------------------


def operands(program: str, args: list[str]) -> list[str]:
    """The file operands of a call: what is left once options, their values and grep's pattern go."""
    return getopt(program, args).operands


# The options that make a program read a tree: grep's -r, -R, -d recurse and --directories=recurse, and ls -R.
RECURSING: dict[str, tuple[str, tuple[str, ...]]] = {
    "grep": ("rRd", ("recursive", "dereference-recursive", "directories")),
    "ls": ("R", ("recursive",)),
}


# The programs that read the directory they run in when they are given no file.
OWN_DIRECTORY = frozenset({"grep", "du", "ls"})


def _recurses(program: str, args: list[str]) -> bool:
    """Whether a call reads a tree. du always does. An option counts wherever it seems to be one."""
    if program not in RECURSING:
        return program == "du"
    letters, longs = RECURSING[program]
    return _has(letters, longs)(args) or bool(getopt(program, args).options & {*letters, *longs})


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


def _overlap(one: str, other: str) -> bool:
    """Whether some name matches both patterns, where '*' is any text, '?' any character and the rest is literal."""
    row = [True] + [False] * len(other)
    for index, char in enumerate(other, start=1):
        row[index] = row[index - 1] and char == "*"
    for mine in one:
        above, row = row, [row[0] and mine == "*"]
        for index, char in enumerate(other, start=1):
            if "*" in (mine, char):
                row.append(above[index] or row[index - 1])
            else:
                row.append(above[index - 1] and ("?" in (mine, char) or mine == char))
    return row[-1]


def _could_be_denied(policy: tool_policy.Policy, head: Path, name: str) -> bool:
    """Whether a name the glob could match in head, there now or not, is denied or leads to something that is."""
    for rule in policy.deny:
        if rule.tool != "Read" or rule.content is None:
            continue
        pattern = _home(rule.content, policy.home).casefold()
        parts = [part for part in pattern.split("/") if part]
        if not pattern.startswith("/"):
            # '**/*.env' may sit in any directory.
            if any(part != "**" and _overlap(part, name.casefold()) for part in parts):
                return True
            continue
        for index, part in enumerate([*head.parts[1:], name]):
            if index >= len(parts) or not _overlap(parts[index], part.casefold()):
                break
            if parts[index] == "**":
                return True
        else:
            return True
    return False


def _glob_shape(name: str, words: list[Word]) -> str | None:
    """Why the globs in a call may not stand there, or None. A shell expands one before the program sees it."""
    if not any(word.glob for word in words):
        return None
    if name not in GLOB_PROGRAMS:
        return f"{name} needs its arguments written out: no glob"
    places = getopt(name, [word.text for word in words]).places
    for place, word in enumerate(words):
        if not word.glob:
            continue
        head, _, last = word.text.rpartition("/")
        if place not in places or "[" in word.text or any(char in GLOB for char in head):
            return "a glob may only be * or ?, in the last part of a file's path"
        if not head and last[0] in "*?-":
            return "a glob needs a name or a path before it, such as ./*"
    return None


def _check_glob(policy: tool_policy.Policy, raw: str, base: Path, recursive: bool) -> str | None:
    pattern = _home(raw, policy.home)
    head = _resolve(os.path.dirname(raw) or ".", base, policy.home)
    if _could_be_denied(policy, head, os.path.basename(raw)):
        return f"{raw}: the glob could match a file that is denied"
    matches = glob.glob(pattern if os.path.isabs(pattern) else str(base / pattern), include_hidden=True)
    for path in [str(head), *matches]:
        problem = _check_path(policy, path, base, recursive and path != str(head))
        if problem:
            return problem
    return None


def _check_path(policy: tool_policy.Policy, raw: str, base: Path, recursive: bool) -> str | None:
    target = _resolve(raw, base, policy.home)
    # A device can stall the turn for good (/dev/zero, /dev/tty), as tail -f would.
    if target.parts[:2] == ("/", "dev") and str(target) != DEV_NULL:
        return f"{target}: reading a device needs approval"
    problem = tool_policy.read_problem(policy, target, recursive)
    return f"{target}: {problem}" if problem else None


def _check_call(policy: tool_policy.Policy, words: list[Word], call: Call, base: Path, recursive: bool) -> str | None:
    """Why a file a GETOPT program is given may not be read, or None. Every value is taken as a path, a pattern too."""
    plain = [word.text for word in words if not word.text.startswith("-") and not word.glob]
    named = [words[place].text for place in call.places if not words[place].glob]
    for raw in dict.fromkeys(call.files + plain + named + call.values + call.joined):
        problem = _check_path(policy, raw, base, recursive) if raw not in ("", "-") else None
        if problem:
            return problem
    for word in words:
        problem = _check_glob(policy, word.text, base, recursive) if word.glob else None
        if problem:
            return problem
    return None


def _diff_problem(call: Call, base: Path, home: Path) -> str | None:
    """diff follows the links inside a directory, to files no path check sees."""
    named = call.files + call.operands
    return "diff of directories needs approval" if any(_resolve(raw, base, home).is_dir() for raw in named) else None


def _check_words(policy: tool_policy.Policy, words: list[Word], base: Path, recursive: bool) -> str | None:
    """The same for git and sed, whose options are limited by their own rules."""
    ended = False
    for word in words:
        if not ended and word.text == "--":
            ended = True
            continue
        for raw in _candidates(word, ended):
            problem = _check_path(policy, raw, base, recursive)
            if problem:
                return problem
    return None


# --- the shell's directory -----------------------------------------------------

# Programs that run as their own process, so cannot move the shell that started them. A command word outside this
# set (a builtin, a function, an alias, anything quoted) may be cd by another name: the directory is then forgotten.
# Forgetting it needlessly only costs a cd to an absolute directory at the start of later lines.
SHELL_SAFE = frozenset(PROGRAMS) | frozenset(
    {"uv", "uvx", "python3", "kubectl", "gh", "ssh", "curl", "jq", "find", "awk", "journalctl", "docker", "env"}
    | {"timeout", "xargs", "sudo", "true", "false", "test", "which", "basename", "dirname", "realpath", "readlink"}
)


def changes_directory(command: str) -> bool:
    """Whether running command may leave the shell in another directory for the next call. Fails closed: a line
    the scanner cannot split, or one with any command word it does not know to be a separate program, may. A word
    with '=' is an assignment, whatever its value looks like: the command it goes before is not judged here."""
    try:
        segments = split(command)
    except Refused:
        return True
    for words in segments:
        name = words[0]
        if name.quoted or name.glob:
            return True
        if "=" in name.text or (name.text not in SHELL_SAFE and "/" not in name.text):
            return True
    return False


# --- when the directory is not known (homelabia#715) ------------------------------

UNKNOWN_CWD = (
    "the shell's directory is not known after an earlier command; write every path in full, or start the line with "
    "cd to an absolute directory"
)
# Where a word that is not a file (grep's pattern) resolves when the directory is unknown: nowhere that exists.
NOWHERE = Path("/nonexistent")
# Programs none of whose short options takes a file when joined to it. For the others a cluster asks.
PLAIN_OPTIONS = frozenset({"cat", "nl", "cut", "column", "head", "tail", "wc", "sort", "uniq", "stat"})
# A wide net for anything that looks like an option naming a file. It can only add a request.
_SEEMS_TO_NAME_A_FILE = {
    "grep": _refusing("f", ("file", "exclude-from"), UNKNOWN_CWD),
    "du": _refusing("X", ("exclude-from",), UNKNOWN_CWD),
}


def _needs_directory(name: str, args: list[str], home: Path) -> str | None:
    """Why what a call reads depends on the directory it runs in, or None: every file it names is a full path.

    Errs towards asking: an option that names a file asks, and so does any other value that is not a full path.
    """
    if name == "sed":
        named = sed_scripts(args)[1]
    elif name not in GETOPT:
        return None  # hostname takes no file, and git has been given its directory
    else:
        call = getopt(name, args)
        clustered = any(arg[:1] == "-" and arg[1:2] != "-" and len(arg) > 2 for arg in args)
        reads_here = name in OWN_DIRECTORY and not call.operands and (name != "grep" or _recurses(name, args))
        seems = name in _SEEMS_TO_NAME_A_FILE and _SEEMS_TO_NAME_A_FILE[name](args)
        if seems or call.files or reads_here or (clustered and name not in PLAIN_OPTIONS | OWN_DIRECTORY | {"tr"}):
            return UNKNOWN_CWD
        named = [] if name in ("tr", "date") else list(call.operands)
        if name not in OWN_DIRECTORY | {"tr"}:
            counts = {b for a, b in zip(args, args[1:], strict=False) if a in ("-n", "-c") and b.isdigit()}
            named += [value for value in call.values if not (name in ("head", "tail") and value in counts)]
    return None if all(os.path.isabs(_home(word, home)) for word in named if word != "-") else UNKNOWN_CWD


# --- the judge ----------------------------------------------------------------


def _shape_problem(name: str, words: list[Word], args: list[str]) -> str | None:
    """Why a program's arguments are not a read whatever files they name, or None."""
    try:
        if name in GETOPT:
            getopt(name, args)
        problem = _glob_shape(name, words[1:])
        if problem:
            return problem
        return PROGRAMS[name].check(args)
    except Refused as why:
        return str(why)


def _segment(policy: tool_policy.Policy, words: list[Word], base: Path | None) -> str | None:  # noqa: PLR0911  pylint: disable=too-many-return-statements
    """Why one simple command is not read-only, or None. base is None when the shell's directory is not known."""
    name = words[0]
    if name.quoted or name.glob or name.text not in PROGRAMS:
        return f"'{name.text}' is not on the read-only list"
    spec = PROGRAMS[name.text]
    args = [word.text for word in words[1:]]
    problem = _shape_problem(name.text, words, args)
    if problem:
        return problem
    rest = words[1:]
    if name.text == "git":
        # git reads the whole work tree: the tree is checked, and its paths resolve from -C.
        directory, after, _why = git_parts(args)
        if base is None:
            if directory is None or not os.path.isabs(_home(directory, policy.home)):
                return UNKNOWN_CWD
            base = NOWHERE
        target = base if directory is None else _resolve(directory, base, policy.home)
        # git finds its repository from there upwards, and then reads the whole of it.
        top = next((folder for folder in (target, *target.parents) if (folder / ".git").exists()), target)
        problem = tool_policy.read_problem(policy, top, recursive=True)
        if problem:
            return f"{top}: {problem}"
        base, rest = target, rest[len(rest) - len(after) :]
    if not spec.paths:
        return None
    if base is None:
        problem = _needs_directory(name.text, args, policy.home)
        if problem:
            return problem
        base = NOWHERE
    recursive = spec.recursive(args)
    if name.text in OWN_DIRECTORY and _recurses(name.text, args) and not operands(name.text, args):
        problem = tool_policy.read_problem(policy, base, recursive=True)
        if problem:
            return f"{base}: {problem}"
    if name.text in GETOPT:
        call = getopt(name.text, args)
        problem = _diff_problem(call, base, policy.home) if name.text == "diff" else None
        return problem or _check_call(policy, rest, call, base, recursive)
    return _check_words(policy, rest, base, recursive)


def judge(command: str, policy: tool_policy.Policy, cwd: Path | None) -> Verdict:  # noqa: PLR0911  pylint: disable=too-many-return-statements
    """Whether command only reads, and so may run without an approval; the reason says which rule decided.

    cwd is the directory the shell is in, or None when it is not known (see changes_directory): then a line
    passes only if every file it names is a full path, or it starts with cd to an absolute directory or to ~.
    """
    try:
        segments = split(command)
    except Refused as why:
        return Verdict(False, str(why))
    base = Path(os.path.realpath(cwd)) if cwd is not None else None
    names = []
    for position, words in enumerate(segments):
        if any("~" in word.text and (word.quoted or word.text.startswith("-")) for word in words):
            return Verdict(False, "'~' stands for the home directory only at the start of a word without quotes")
        if words[0].text == "cd" and not words[0].quoted:
            if position != 0 or len(words) != 2 or words[1].glob or words[1].text == "-":
                return Verdict(False, "cd is allowed only first, with one directory")
            if ".." in words[1].text.split("/"):
                # After a link, a shell and the kernel disagree about what '..' is.
                return Verdict(False, "cd needs a directory without '..'")
            raw = _home(words[1].text, policy.home)
            if base is None and not os.path.isabs(raw):
                return Verdict(False, UNKNOWN_CWD)
            target = _resolve(raw, base or Path("/"), policy.home)
            # A cd that fails leaves the shell where it was, and the paths after it would be judged from the wrong one.
            if not target.is_dir() or not os.access(target, os.X_OK):
                return Verdict(False, f"{target}: cd needs an existing directory")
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
