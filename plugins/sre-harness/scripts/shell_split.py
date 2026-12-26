"""Reads a shell line as the shell does: quotes, heredocs, substitutions and operators.

Used by shell_mutations.py, which judges the simple commands this finds.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from shell_feeds import LEADING_KEYWORDS, LIVE, OTHER_STREAM, Segment

OPERATOR_CHARS = frozenset(";&|<>()")


@dataclass(frozen=True)
class Heredoc:
    body: str
    quoted: bool


@dataclass
class Prepared:
    text: str
    subs: list[str] = field(default_factory=list)
    sinks: set[int] = field(default_factory=set)  # the substitutions that read: >( … )
    heredocs: list[Heredoc] = field(default_factory=list)


class Unparsable(ValueError):
    pass


def _close(text: str, start: int) -> int:
    """Index of the ')' that closes the '(' at text[start], reading quotes as the shell does."""
    depth, i, single, double = 1, start + 1, False, False
    while i < len(text):
        char = text[i]
        if single:
            single = char != "'"
        elif char == "\\":
            i += 1
        elif char == '"':
            double = not double
        elif char == "'" and not double:
            single = True
        elif char == "`":
            end = text.find("`", i + 1)
            if end < 0:
                raise Unparsable("unterminated backquote")
            i = end
        elif not double and char == "(":
            depth += 1
        elif not double and char == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise Unparsable("unbalanced parenthesis")


def _backquote_end(text: str, start: int) -> int:
    i = start + 1
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == "`":
            return i
        i += 1
    raise Unparsable("unterminated backquote")


def _heredoc_word(text: str, i: int) -> tuple[str, bool, bool, int]:
    """(delimiter, quoted, strip_tabs, next index) for the heredoc operator ending just before text[i]."""
    strip = text.startswith("-", i)
    i += 1 if strip else 0
    while i < len(text) and text[i] in " \t":
        i += 1
    start = i
    while i < len(text) and not text[i].isspace() and text[i] not in OPERATOR_CHARS:
        i += 1
    word = text[start:i]
    delimiter = word.replace("'", "").replace('"', "").replace("\\", "")
    if not delimiter:
        raise Unparsable("heredoc without a delimiter")
    return delimiter, delimiter != word, strip, i


def _heredoc_bodies(text: str, i: int, pending: list[tuple[str, bool, bool]]) -> tuple[list[Heredoc], int]:
    """Read the bodies of the heredocs opened on a line, starting just after its newline."""
    bodies = []
    for delimiter, quoted, strip in pending:
        lines = []
        while i < len(text):
            end = text.find("\n", i)
            end = len(text) if end < 0 else end
            line = text[i:end]
            i = end + 1
            if (line.lstrip("\t") if strip else line) == delimiter:
                break
            lines.append(line)
        bodies.append(Heredoc("\n".join(lines), quoted))
    return bodies, i


# The stream a redirect names, as a word of its own just before it: '3< file', '{fd}< file'.
STREAM = re.compile(r"(?:^|(?<!\\)[\s;|()&<>])([0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})$")


def _pop_stream(out: list[str]) -> bool:
    """Take the stream a redirect names off the text; whether it is another one than stdin."""
    match = STREAM.search("".join(out[-80:]))
    if match is None:
        return False
    del out[-len(match.group(1)) :]  # each of its characters is an item of its own
    return match.group(1).strip("0") != ""


# One pass over the line, one branch per shell construct.
def prepare(command: str) -> Prepared:  # noqa: PLR0912, PLR0915  pylint: disable=too-many-branches,too-many-statements
    """Take comments, substitutions and heredoc bodies out of a line; newlines become ';'."""
    out: list[str] = []
    prepared = Prepared("")
    pending: list[tuple[str, bool, bool]] = []
    single = double = False
    i = 0
    while i < len(command):
        char = command[i]
        if single:
            out.append(char)
            single = char != "'"
            i += 1
        elif char == "\\":
            if command.startswith("\n", i + 1):
                i += 2  # line continuation
            else:
                out.append(command[i : i + 2])
                i += 2
        elif char == '"':
            double = not double
            out.append(char)
            i += 1
        elif char == "'" and not double:
            single = True
            out.append(char)
            i += 1
        elif command.startswith("$((", i):
            end = _close(command, i + 1)
            # Arithmetic is not a command, but it can hold a substitution.
            inner = prepare(command[i + 3 : end - 1] if command[end - 1] == ")" else command[i + 2 : end])
            prepared.subs.extend(inner.subs)
            out.append("0")
            i = end + 1
        elif command.startswith("$(", i) or (not double and command.startswith(("<(", ">("), i)):
            end = _close(command, i + 1)
            if char == ">":
                prepared.sinks.add(len(prepared.subs))
            prepared.subs.append(command[i + 2 : end])
            out.append(f"\x00S{len(prepared.subs) - 1}\x00")
            i = end + 1
        elif char == "`":
            end = _backquote_end(command, i)
            prepared.subs.append(command[i + 1 : end].replace("\\`", "`"))
            out.append(f"\x00S{len(prepared.subs) - 1}\x00")
            i = end + 1
        elif char == "$" and command[i + 1 : i + 2] and not command[i + 1].isspace():
            out.append(LIVE + "$")
            i += 1
        elif not double and command.startswith(">|", i):
            out.append(">")  # it writes to a file; the bar is not a pipe
            i += 2
        elif not double and char == "<" and _pop_stream(out):
            out.append(f" {OTHER_STREAM} ")  # the redirect itself is read next
        elif not double and command.startswith("<<<", i):
            out.append(" <<< ")
            i += 3
        elif not double and command.startswith("<<", i):
            delimiter, quoted, strip, i = _heredoc_word(command, i + 2)
            pending.append((delimiter, quoted, strip))
            out.append(f" << \x00H{len(prepared.heredocs) + len(pending) - 1}\x00 ")
        elif not double and char == "#" and (not out or out[-1][-1:] in ("", " ", "\t", ";", "&", "|", "(", ")")):
            end = command.find("\n", i)
            i = len(command) if end < 0 else end  # a comment runs to the end of the line
        elif not double and char == "\n":
            out.append(" ; ")
            i += 1
            if pending:
                bodies, i = _heredoc_bodies(command, i, pending)
                prepared.heredocs.extend(bodies)
                pending = []
        else:
            out.append(char)
            i += 1
    prepared.heredocs.extend(Heredoc("", quoted) for _delimiter, quoted, _strip in pending)
    prepared.text = "".join(out)
    return prepared


def split(text: str) -> list[Segment]:
    """Simple commands, split at unquoted operators; redirection targets kept apart from the words."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    # bash starts a comment only at the start of a word, and prepare has already removed them.
    lexer.commenters = ""
    segments = [Segment()]
    target, other_stream = "", False
    for token in lexer:
        if token and set(token) <= OPERATOR_CHARS:
            target = token if "<" in token or ">" in token else ""
            words = segments[-1].argv
            other_stream = bool(target) and words[-1:] == [OTHER_STREAM]
            if other_stream:
                words.pop()
            elif ">" in target:
                stream = words.pop() if words and words[-1].isdigit() else "1"  # the '2' of '2>&1' names a stream
                segments[-1].writes_elsewhere |= stream == "1"
            # '>', '2>&', '&>' redirect within one command; anything else ('&&', '|', ';', '(') separates two.
            if not target or set(token) & set(";|()"):
                if not segments[-1].argv and not segments[-1].redirects:
                    segments[-1].before.append(token)
                else:
                    segments.append(Segment(before=[token]))
        elif target:
            segments[-1].redirects.append(token)
            if "<" in target and not other_stream:
                if segments[-1].stdin is not None:
                    segments[-1].overridden.append(segments[-1].stdin)
                segments[-1].stdin = (target.lstrip(";|()&"), token)
            target = ""
        else:
            segments[-1].argv.append(token)
    return _finished(segments)


def first_word(argv: list[str]) -> int:
    """Where a segment's own words start, after shell keywords."""
    return next((at for at, word in enumerate(argv) if word not in LEADING_KEYWORDS), len(argv))


def _finished(segments: list[Segment]) -> list[Segment]:
    """The segments that hold something, with the marks for the shell's own expansions kept apart."""
    kept = []
    for segment in segments:
        first = first_word(segment.argv)
        if segment.argv[first : first + 1] == ["function"] and segment.argv[first + 2 : first + 3] == ["{"]:
            # 'function name { command': the body starts in the same segment.
            kept.append(Segment(argv=segment.argv[: first + 2], before=segment.before))
            segment.argv, segment.before = segment.argv[first + 2 :], []
        elif first and segment.argv[first - 1 : first + 1] == ["time", "-p"]:
            del segment.argv[first]
        if segment.argv or segment.redirects:
            kept.append(segment)
    for segment in kept:
        segment.marked = segment.argv
        segment.argv = [word.replace(LIVE, "") for word in segment.argv]
        segment.redirects = [word.replace(LIVE, "") for word in segment.redirects]
    return kept


def heredoc_substitutions(body: str) -> tuple[list[str], str]:
    """The commands substituted into an unquoted heredoc body, where quotes are plain text; and what is left of it."""
    found, rest, i = [], [], 0
    while i < len(body):
        if body[i] == "\\":
            rest.append(body[i : i + 2])
            i += 2
            continue
        try:
            if body.startswith("$((", i):
                rest.append("$((")
                i += 3
                continue
            if body.startswith("$(", i) or body[i] == "`":
                start, end = (i + 1, _backquote_end(body, i)) if body[i] == "`" else (i + 2, _close(body, i + 1))
                found.append(body[start:end])
                rest.append("x")
                i = end + 1
                continue
        except Unparsable:
            found.append(body[i:])  # fail closed: the rest is judged as a command
            break
        rest.append(body[i])
        i += 1
    return found, "".join(rest)
