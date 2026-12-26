"""The gh calls that only read, for the read-only judge (homelabia#734, ADR 0040).

The same four reads chat_policy.READ_ONLY_BASH lets run alone, held to a tighter form where they join a line: each
option is on a list here, the repository is named, and it is on github.com. gh's --jq filter can read gh's own
environment, which holds the GitHub token, so a filter that names env asks. The gateway image's shim
(gateway/container/gh-shim.sh) refuses such a filter for every gh call, however it was allowed.
"""

from __future__ import annotations

import re

READS = frozenset({("issue", "view"), ("issue", "list"), ("pr", "view"), ("pr", "list")})

FILTERS = frozenset({"--jq", "-q"})
REPO = frozenset({"--repo", "-R"})
_BOTH = {"--json": 1, "--jq": 1, "-q": 1, "--template": 1, "-t": 1, "--repo": 1, "-R": 1}
_VIEW = {**_BOTH, "--comments": 0, "-c": 0}
_LIST = {
    **_BOTH,
    **dict.fromkeys(("--app", "--assignee", "-a", "--author", "-A", "--label", "-l", "--limit", "-L"), 1),
    **dict.fromkeys(("--search", "-S", "--state", "-s"), 1),
}
# Each option and whether it takes a value. Not --web, which starts a program.
OPTIONS: dict[tuple[str, str], dict[str, int]] = {
    ("issue", "view"): _VIEW,
    ("pr", "view"): _VIEW,
    ("issue", "list"): {**_LIST, "--mention": 1, "--milestone": 1, "-m": 1, "--type": 1},
    ("pr", "list"): {**_LIST, "--base": 1, "-B": 1, "--head": 1, "-H": 1, "--draft": 0, "-d": 0},
}

# owner/name only: gh also takes a host before it.
NAME = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
URL = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(?:issues|pull)/[0-9]+")
# jq reaches the environment only by these two names, and a name cannot be written any other way.
ENVIRONMENT = re.compile(r"(?<![A-Za-z0-9_])(?:env|ENV)(?![A-Za-z0-9_])")


def _value_problem(name: str, value: str) -> str | None:
    if name in FILTERS and ENVIRONMENT.search(value):
        return "a gh filter that names env could read gh's token"
    if name in REPO and not NAME.fullmatch(value):
        return f"gh {name} takes owner/name here"
    return None


def check(args: list[str]) -> str | None:
    """Why 'gh <args>' is not one of the reads, or None."""
    call = (args[0], args[1]) if len(args) > 1 else ("", "")
    if call not in READS:
        return "gh may only issue view, issue list, pr view or pr list"
    options, rest = OPTIONS[call], iter(args[2:])
    given: list[str] = []
    named = False
    for arg in rest:
        if not arg.startswith("-"):
            given.append(arg)
            continue
        # A long option may hold its value; a short one may not here, so no cluster is read two ways.
        name, eq, value = arg.partition("=") if arg.startswith("--") else (arg, "", "")
        if name not in options or (eq and not options[name]):
            return f"gh {name} needs approval: not on the list of options that only read"
        if not options[name]:
            continue
        value = value if eq else next(rest, "")
        problem = _value_problem(name, value)
        if problem:
            return problem
        named = named or name in REPO
    if call[1] == "list":
        problem = "gh list takes no argument but options" if given else None
    elif len(given) == 1 and URL.fullmatch(given[0]):
        return None
    else:
        problem = None if len(given) == 1 and given[0].isdecimal() else "gh view needs one number or github.com address"
    return problem or (None if named else "gh needs --repo owner/name here")
