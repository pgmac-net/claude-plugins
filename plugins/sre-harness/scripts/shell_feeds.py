"""Work out what a shell line feeds each of its simple commands on stdin.

Used by shell_mutations.py, which judges the commands a shell reads from stdin (homelabia#737).
Three answers are possible for a command:

* None: the line does not say. Its stdin is the line's own, such as a terminal, or the heredoc of
  the ssh that carries the line.
* A Feed: the text the command reads can be told from the line, as in 'echo umount /x | bash'.
* UNSEEN: it reads something the line does not show, as in 'curl … | bash'.

It leans towards "does not show": only echo, printf, a heredoc or here-string, and a plain cat or
tee that passes one of them on, are read as text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Placeholders for what shell_mutations takes out of a line. A shell command cannot contain NUL, so input
# cannot forge one.
SUB_MARK = re.compile("\x00S(\\d+)\x00")
HEREDOC_MARK = re.compile("\x00H(\\d+)\x00")
# Put before a '$' that the shell expands, which quotes would tell and shlex takes away; and before '<' for a
# redirect of a stream other than stdin, as in '3< file'.
LIVE = "\x00V\x00"
OTHER_STREAM = "\x00F\x00"
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=")
VARIABLE_WORD = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
LEADING_KEYWORDS = frozenset({"do", "then", "else", "elif", "if", "while", "until", "!", "{", "}", "time"})

OPENING = frozenset({"{", "if", "while", "until", "for", "select", "case"})
CLOSING = frozenset({"}", "fi", "done", "esac"})

MAX_NESTING = 40
# An operator between commands. '||' and '&&' come before '|' and '&'; '|&' is a pipe.
OPERATOR = re.compile(r"\|\||&&|\|&?|[&;()]")
REDIRECT = re.compile(r"&?[<>]+[&|]?")
# Commands that print nothing, so a group holding them still has output that can be told.
SILENT = frozenset(": true false unset sleep shift read wait test [ [[ break continue for select case".split())
# These print nothing when given operands, and list things when given none or an option ('export -p', 'cd -').
SILENT_WITH_OPERANDS = frozenset({"cd", "set", "export", "local", "readonly", "umask"})
SHELL_OPTIONS = re.compile(r"[-+][euxofhnCEHTk]+")  # set -euo pipefail
ESCAPE = re.compile(r"\\(.)", re.DOTALL)
ESCAPES = {"n": "\n", "t": "\t", "\\": "\\"}
# \x72, \0162, \c and the like: the text is not what it looks like.
LIVE_VARIABLE = re.compile(re.escape(LIVE) + r"(?:\$([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)\})")
LIVE_NAME = re.compile(re.escape(LIVE) + r"\$\{?[!#]?([A-Za-z_][A-Za-z0-9_]*)")
# u{mount,x}: the shell writes out each of the alternatives.
BRACES = re.compile(r"\{[^\s{}]*(,|\.\.)[^\s{}]*\}")
HIDDEN_ESCAPE = re.compile(r"\\[0-7xuUcabefrvE]")


@dataclass
class Segment:  # pylint: disable=too-many-instance-attributes
    """One simple command: its words, what it redirects to, what redirects its stdin, and the operators before it."""

    argv: list[str] = field(default_factory=list)
    redirects: list[str] = field(default_factory=list)
    stdin: tuple[str, str] | None = None
    before: list[str] = field(default_factory=list)
    overridden: list[tuple[str, str]] = field(default_factory=list)  # earlier redirects of stdin, which zsh reads too
    fed: list[int] = field(default_factory=list)  # the numbers of the heredocs on its stdin
    writes_elsewhere: bool = False  # its stdout is redirected
    marked: list[str] = field(default_factory=list)  # argv with LIVE before each '$' the shell expands


@dataclass(eq=False)
class Feed:
    """The text a command reads on stdin, or UNSEEN."""

    text: str
    sources: frozenset[int] = frozenset()  # the segments the text comes from
    used: bool = False  # a shell has read it


UNSEEN = Feed("")  # compared by identity: the line does not show what is read
NOTHING = Feed("")  # an empty stdin, such as /dev/null


@dataclass(eq=False)
class _Node:
    """A simple command (index), or a group of pipelines: { }, ( ), or if, for, while and case to their end."""

    index: int = -1
    pipelines: list[list[_Node]] = field(default_factory=list)
    stdin: tuple[str, str] | None = None
    pipeline: list[_Node] = field(default_factory=list)
    place: int = 0
    parent: _Node | None = None
    is_case: bool = False


def _plain(redirect: tuple[str, str] | None) -> tuple[str, ...]:
    """A redirect as it was written."""
    return tuple(word.replace(LIVE, "") for word in redirect or ())


def _is_silent(program: str, operands: list[str]) -> bool:
    if program == "set":
        return bool(operands) and SHELL_OPTIONS.fullmatch(operands[0]) is not None and operands != ["-o"]
    if program in SILENT_WITH_OPERANDS:
        return bool(operands) and not any(word.startswith("-") for word in operands)
    return program in SILENT


def _program(argv: list[str]) -> list[str]:
    """The words from the program on, after shell keywords and assignments."""
    start = 0
    while start < len(argv) and (argv[start] in LEADING_KEYWORDS or ASSIGNMENT.match(argv[start])):
        start += 1
    return argv[start:]


class Feeds:
    """The pipelines and groups of one line, and what each simple command in it reads on stdin."""

    def __init__(self, segments: list[Segment], variables: dict[str, tuple[str, ...]]) -> None:
        self._segments = segments
        self._variables = variables  # filled in by the caller as it goes along the line
        self._functions: set[str] | None = None  # the names the line gives to functions
        self._leaves: dict[int, _Node] = {}
        self._inputs: dict[_Node, Feed | None] = {}
        self._outputs: dict[_Node, Feed | None] = {}
        self._too_deep = False
        self._build()

    # ---- structure

    def _build(self) -> None:
        open_groups = [_Node()]
        closed: _Node | None = None  # the group that has just ended, which a redirect would belong to
        joined = False  # the last operator was a pipe

        def add(node: _Node) -> None:
            nonlocal joined
            group = open_groups[-1]
            if not joined or not group.pipelines:
                group.pipelines.append([])
            node.parent, node.pipeline = group, group.pipelines[-1]
            node.place = len(node.pipeline)
            node.pipeline.append(node)
            joined = False

        def start(word: str) -> None:
            if len(open_groups) > MAX_NESTING:
                self._too_deep = True
                return
            node = _Node(is_case=word == "case")
            add(node)
            open_groups.append(node)

        def end() -> _Node | None:
            return open_groups.pop() if len(open_groups) > 1 else None

        for index, segment in enumerate(self._segments):
            for operator in (o for token in segment.before for o in OPERATOR.findall(REDIRECT.sub("", token))):
                ends_pattern = operator == ")" and open_groups[-1].is_case
                if operator == "(":
                    start(operator)
                elif operator in ("|", "|&"):
                    joined = True
                # Any other operator ends the pipeline, but a newline just after a pipe does not.
                closed = end() if operator == ")" and not ends_pattern else None
            words = list(segment.argv)
            if words and words[0] in CLOSING:
                closed, words = end(), []
            if not words and closed is not None:
                closed.stdin = segment.stdin
                continue
            while words and words[0] in LEADING_KEYWORDS | OPENING:
                word = words.pop(0)
                if word in OPENING:
                    start(word)
            if segment.argv and not words and segment.stdin is None:
                continue  # only keywords, as in 'time ( … )': the group that follows takes this place
            self._leaves[index] = _Node(index=index, stdin=segment.stdin)
            add(self._leaves[index])

    # ---- what is fed

    def into(self, index: int) -> Feed | None:
        """What the simple command at this index reads on stdin."""
        if self._too_deep:
            return UNSEEN
        node = self._leaves.get(index)
        return self._input(node) if node else None

    def replaced(self, index: int) -> Feed | None:
        """What an earlier 'exec < file' may have made the line's own stdin: it can sit in a subshell or a condition."""
        found = []
        for earlier in range(index):
            segment = self._segments[earlier]
            if segment.stdin is not None and _program(segment.argv) == ["exec"] and earlier in self._leaves:
                found.append(self._redirected(self._leaves[earlier]))
        feeds = [feed for feed in found if feed is not None and feed is not NOTHING]
        return UNSEEN if len(feeds) > 1 else feeds[0] if feeds else None

    def _input(self, node: _Node) -> Feed | None:
        # Each node is worked out once, from the left, so a long pipeline does not recurse along its length.
        if node not in self._inputs:
            for earlier in node.pipeline[: node.place]:
                if earlier not in self._outputs:
                    self._outputs[earlier] = self._output(earlier)
            self._inputs[node] = self._read(node)
        return self._inputs[node]

    def _read(self, node: _Node) -> Feed | None:
        own = self._redirected(node)
        if own is not None:
            return own
        if node.place:
            return self._outputs[node.pipeline[node.place - 1]]
        return self._input(node.parent) if node.parent else None

    def _redirected(self, node: _Node) -> Feed | None:
        """What a redirect of its stdin feeds a command or group; None when it has none or it changes nothing."""
        if node.stdin is None:
            return None
        operator, target = node.stdin
        if HEREDOC_MARK.search(target):
            return UNSEEN  # the caller puts the body in place of the mark; what is left could not be found
        if operator in ("<<", "<<<"):
            text = self.body(target) if operator == "<<" else self._shown([target])
            text = text + "\n" if text else text
            return UNSEEN if text is None else Feed(text, frozenset({node.index}))
        if target in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0") or (operator == "<&" and target == "0"):
            return None
        return NOTHING if target == "/dev/null" or (operator == "<&" and target == "-") else UNSEEN

    def body(self, body: str) -> str | None:
        """A heredoc as the shell passes it on; None when a variable in it may hold more than one value.

        A variable the line does not set stays as it is, as in a command written on the line itself.
        """
        text = LIVE_VARIABLE.sub(self._value, body)
        # Also '${A:-x}' and the like, which are not worked out.
        return None if any(name in self._variables for name in LIVE_NAME.findall(text)) else text.replace(LIVE, "")

    def _output(self, node: _Node) -> Feed | None:
        """What a command or group prints; None when that is what the line's own stdin holds."""
        if node.index < 0:
            return self._group_output(node)
        words = _program(self._segments[node.index].marked)
        if not words:
            return self._input(node) if node.stdin else NOTHING  # zsh prints what a lone '< file' reads
        program = words[0].rsplit("/", 1)[-1]
        if _is_silent(program, words[1:]):
            return NOTHING
        if self._segments[node.index].writes_elsewhere:
            return UNSEEN  # '>&2' may still reach the pipe, and zsh writes to a file and the pipe both
        if program == "tee" or (program == "cat" and set(words[1:]) <= {"-"}):
            return self._input(node)
        text = None
        if program == "echo":
            text = self._echo(words[1:])
        elif program == "printf":
            text = self._printf(words[1:])
        return UNSEEN if text is None else Feed(text, frozenset({node.index}))

    def _group_output(self, node: _Node) -> Feed | None:
        printed = []
        for pipeline in node.pipelines:
            self._input(pipeline[-1])  # works out the ones before it
            printed.append(self._output(pipeline[-1]))
        said = [feed for feed in printed if feed is not NOTHING]
        if len(said) == 1:
            return said[0]
        shown = [feed for feed in said if feed is not None and feed is not UNSEEN]
        if len(shown) != len(said) or not all(re.search(r"(?<!\\)\n\Z", feed.text) for feed in shown[:-1]):
            return UNSEEN  # also when one text runs on into the next, which may not have been printed: echo -n '# '
        return Feed("".join(feed.text for feed in shown), frozenset().union(*(feed.sources for feed in shown)))

    # ---- text of echo, printf and here-strings

    def _shown(self, words: list[str]) -> str | None:
        """The words as the shell passes them, or None when one holds an expansion that is not in the line."""
        shown = [LIVE_VARIABLE.sub(self._value, word) for word in words]
        if any(LIVE in word or SUB_MARK.search(word) or BRACES.search(word) for word in shown):
            return None
        return " ".join(shown)

    def _value(self, match: re.Match[str]) -> str:
        """The value of a variable set earlier in the line; the match as it was when it is not known."""
        values = self._variables.get(match.group(1) or match.group(2), ())
        known = len(values) == 1 and not re.search(r"[$`\x00]", values[0])
        return values[0] if known else match.group(0)

    def _echo(self, words: list[str]) -> str | None:
        newline = "\n"
        while words and re.fullmatch(r"-[neE]+", words[0]):
            newline = "" if "n" in words[0] else newline
            words = words[1:]
        if words and LIVE in words[0] and (self._shown(words[:1]) or "-").startswith("-"):
            return None  # it may be an option
        text = self._shown(words)
        # Whether echo reads escapes depends on the shell: a '\n' is taken as a new line, where a command can start.
        # A double backslash is one or two of them, which decides whether the next line is a command of its own.
        return None if text is None or "\\\\" in text or HIDDEN_ESCAPE.search(text) else _unescape(text) + newline

    def _printf(self, words: list[str]) -> str | None:
        words = words[1:] if words[:1] == ["--"] else words
        if not words or words[0].startswith("-"):
            return None
        shown = [self._shown([word]) for word in words]
        if any(word is None for word in shown):
            return None
        form, *values = [str(word) for word in shown]
        parts = form.replace("%%", "\x00").split("%s")
        if any("%" in part for part in parts) or HIDDEN_ESCAPE.search(form.replace("\\\\", "")):
            return None
        parts = [_unescape(part.replace("\x00", "%")) for part in parts]
        holes = len(parts) - 1
        text = ""
        while True:
            # printf goes round its format again while there are values left.
            taken, values = values[:holes], values[holes:]
            taken += [""] * (holes - len(taken))
            text += parts[0] + "".join(value + part for value, part in zip(taken, parts[1:], strict=True))
            if not values or not holes:
                return text

    # ---- functions

    def _defines(self, index: int) -> set[str]:
        """The name this segment gives a function: 'name() …' or 'function name …'."""
        words = _program(self._segments[index].argv)
        if words[:1] == ["function"]:
            return set(words[1:2])
        after = self._segments[index + 1].before if index + 1 < len(self._segments) else []
        return set(words) if len(words) == 1 and "".join(after).startswith("()") else set()

    def calls(self, index: int) -> bool:
        """Whether a segment calls a function that the line defines."""
        if self._functions is None:
            self._functions = {name for at in range(len(self._segments)) for name in self._defines(at)}
        words = _program(self._segments[index].argv)
        return bool(words) and words[0] in self._functions and not self._defines(index)

    # ---- for the report

    def pipeline(self, index: int) -> tuple[str, ...]:
        """The words that feed a command, and the command: 'curl … | bash', or 'bash < fix.sh'."""
        node: _Node | None = self._leaves.get(index)
        if node is None:
            return tuple(self._segments[index].argv)
        while node.parent is not None and node.stdin is None and not node.place:
            node = node.parent
        own = tuple(self._segments[index].argv)
        if node.stdin is not None:
            return (*own, *_plain(node.stdin))
        words: list[str] = []
        for stage in node.pipeline[: node.place]:
            words += [*self._words(stage), "|"]
        return (*words, *own)

    def _words(self, node: _Node) -> list[str]:
        if node.index >= 0:
            return [*self._segments[node.index].argv, *_plain(node.stdin)]
        found: list[str] = ["{"]
        for pipeline in node.pipelines:
            for stage in pipeline:
                found += [*self._words(stage), "|" if stage is not pipeline[-1] else ";"]
        return [*found, "}", *_plain(node.stdin)]


def _unescape(text: str) -> str:
    return ESCAPE.sub(lambda match: ESCAPES.get(match.group(1), match.group(0)), text)
