"""Splits one shell line into its simple commands and words, for the read-only judge (ADR 0040).

It parses, and refuses anything it does not fully understand: every expansion, any grouping, and any redirect
except 2>&1 and output to /dev/null. read_only.py judges what comes out.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from read_options import Refused

# Characters refused anywhere in the line, quoted or not: expansion and line structure.
ANYWHERE = re.compile(r"[$`\n\r\x00]")
# Refused outside quotes: what a shell would treat specially and this scanner does not model.
UNQUOTED = frozenset("\\{}()!#")
GLOB = frozenset("*?[")
DEV_NULL = "/dev/null"


@dataclass
class Word:
    text: str = ""
    glob: bool = False  # an unquoted *, ? or [ is in it
    quoted: bool = False  # some part of it was quoted


# --- scanning -----------------------------------------------------------------


@dataclass
class Scan:  # pylint: disable=too-many-instance-attributes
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
    return scanned(line).segments


def scanned(line: str) -> Scan:
    """The scan of a whole line: its simple commands, and the operators between them."""
    if ANYWHERE.search(line):
        raise Refused("expansion ($ or a backtick) or a line break needs approval")
    scan = Scan(line)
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
    return scan


def _single(scan: Scan) -> None:
    end = scan.line.find("'", scan.pos + 1)
    if end < 0:
        raise Refused("an unterminated quote")
    word = scan.current()
    word.text += scan.line[scan.pos + 1 : end]
    word.quoted = True
    scan.pos = end


def _double(scan: Scan) -> None:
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


def _operator(scan: Scan, char: str) -> None:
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


def _redirect(scan: Scan) -> None:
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


def _tilde(scan: Scan) -> None:
    """'~' only as the start of '~/...' or a whole '~': a shell expands '~name' to another user's home."""
    starts = scan.word is None
    following = scan.peek(1)
    if not starts or following not in ("/", "", " ", "\t", "|", ";", "&"):
        raise Refused("'~' is allowed only as ~/ at the start of a path")
    scan.current().text += "~"
