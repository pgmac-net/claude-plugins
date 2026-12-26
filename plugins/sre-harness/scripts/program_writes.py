"""Rules for programs that change a system only with some of their arguments (homelabia#741).

shell_mutations.py finds the program each simple command runs and asks its rule here whether the
arguments make a change. The rules read arguments the way the program does, since the same program
also does the reads an incident is full of: curl fetches, psql selects, scp copies a log back.
Where an argument cannot be read (a method held in a variable, a query held in a file), the
command counts as a change.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterator

Rule = Callable[[list[str]], bool]

# --------------------------------------------------------------------------- reading arguments


WHOLE_FLAGS = frozenset({"--hsts"})  # flags that are also the start of an option with a value (wget --hsts-file)


def _arguments(
    words: list[str], short: str = "", long: str = "", abbreviates: bool = False
) -> Iterator[tuple[str, str]]:
    """Each argument in order, as (option, value); the option is '' for an operand.

    `short` holds the option letters that take a value and `long` the long options that do. A short
    option's value is the rest of its word, or the next word. Options may follow operands. A program
    that `abbreviates` takes any unique start of a long option (cp --target=/etc), as GNU getopt does.
    """
    takes_value = frozenset(long.split())
    rest = iter(words[1:])
    for word in rest:
        if word == "--":
            yield from (("", operand) for operand in rest)
        elif word.startswith("--"):
            name, joined, value = word.partition("=")
            if abbreviates and name not in takes_value and name not in WHOLE_FLAGS:
                name = next((option for option in sorted(takes_value) if option.startswith(name)), name)
            yield name, value if joined or name not in takes_value else next(rest, "")
        elif word.startswith("-") and len(word) > 1:
            for at, letter in enumerate(word[1:], start=1):
                if letter in short:
                    yield f"-{letter}", word[at + 1 :] or next(rest, "")
                    break
                yield f"-{letter}", ""
        else:
            yield "", word


EXPANSION = re.compile(r"[$\x00`]")  # a variable or a substitution whose value is not in the line


def _operands(words: list[str], short: str = "", long: str = "") -> list[str]:
    return [value for option, value in _arguments(words, short, long) if not option]


# --------------------------------------------------------------------------- copying files

# Folders whose files configure or run a system. Scratch folders and home folders are left out:
# the harness and the agent write there all the time.
SYSTEM_FOLDER = re.compile(r"/(etc|usr|boot|bin|sbin|lib|lib64|opt|srv|root|var|proc|sys|dev)(/|$)")
SCRATCH_FOLDER = re.compile(
    r"/(var/tmp|dev/shm|dev/null|dev/stdout|var/lib/sre-harness/gateway/incident-evidence)(/|$)"
)
REMOTE = re.compile(r"[^/:]+:|(scp|sftp|rsync)://")


# Variables that name a scratch or home folder by convention, when the line does not set them itself.
KNOWN_FOLDERS = frozenset({"HOME", "TMPDIR", "CLAUDE_JOB_DIR"})
KNOWN_FOLDER = re.compile(r"\$\{?(HOME|TMPDIR|CLAUDE_JOB_DIR)\}?(?=/|$)")


def system_path(path: str) -> bool:
    """Whether a destination is in a system folder, or cannot be told from the line."""
    if not path:
        return False
    if EXPANSION.search(KNOWN_FOLDER.sub("", path)):
        return True
    if KNOWN_FOLDER.match(path):
        return ".." in path
    path = re.sub(r"^/+", "/", posixpath.normpath(path))
    return SYSTEM_FOLDER.match(path) is not None and SCRATCH_FOLDER.match(path) is None


def _copy(words: list[str]) -> bool:
    """cp and install write to their last operand, or to the folder -t names."""
    arguments = list(_arguments(words, "tSgmo", "--target-directory --suffix --group --mode --owner", True))
    folders = [value for option, value in arguments if option in ("-t", "--target-directory")]
    operands = [value for option, value in arguments if not option]
    if any(option in ("-d", "--directory") for option, _value in arguments) and words[0].endswith("install"):
        folders = operands  # install -d makes every folder it is given
    return any(system_path(path) for path in folders or operands[-1:])


def _scp(words: list[str]) -> bool:
    operands = _operands(words, "cDFiJloPSX")
    return len(operands) > 1 and (REMOTE.match(operands[-1]) is not None or system_path(operands[-1]))


def _rsync(words: list[str]) -> bool:
    long = (
        "--rsh --filter --exclude --include --exclude-from --include-from --files-from --temp-dir --log-file"
        " --log-file-format --backup-dir --suffix --compare-dest --copy-dest --link-dest --partial-dir --password-file"
        " --max-size --min-size --max-delete --block-size --contimeout --rsync-path --compress-level --skip-compress"
        " --modify-window --checksum-choice --compress-choice --usermap --groupmap --address --sockopts --info --debug"
        " --remote-option --early-input --stop-after --stop-at --write-batch --only-write-batch --read-batch --iconv"
    )
    arguments = list(_arguments(words, "efBTM@", long + " --bwlimit --port --timeout --chown --chmod --out-format"))
    if any(option in ("-n", "--dry-run", "--list-only") for option, _value in arguments):
        return False
    if any(option in ("--remove-source-files", "--remove-sent-files") for option, _value in arguments):
        return True
    operands = [value for option, value in arguments if not option]
    return len(operands) > 1 and (REMOTE.match(operands[-1]) is not None or system_path(operands[-1]))


def find_writes(words: list[str]) -> bool:
    """find deletes what it matched, or writes its list to a system folder."""
    lists = ("-fprint", "-fprint0", "-fprintf", "-fls")
    return "-delete" in words or any(
        word in lists and system_path(target) for word, target in zip(words, words[1:], strict=False)
    )


# --------------------------------------------------------------------------- web requests

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# Prometheus takes a query as a POST too, when it is long. These paths only read.
QUERY_URL = re.compile(
    r"(https?://)?[^/?#]+(/[^?#]*)?/api/v1/(query|query_range|query_exemplars|series|labels)([?#].*)?"
)
CURL_FILES = frozenset(
    "-o --output --output-dir -D --dump-header -c --cookie-jar --trace --trace-ascii --stderr --etag-save --libcurl"
    " --hsts --alt-svc".split()
)
CURL_LONG = (
    "--trace --trace-ascii --stderr --etag-save --etag-compare --libcurl --hsts --alt-svc "
    "--request --data --data-raw --data-binary --data-ascii --data-urlencode --json --form --form-string --upload-file"
    " --config --header --user --user-agent --output --write-out --max-time --connect-timeout --url --cookie"
    " --cookie-jar --cacert --cert --key --resolve --connect-to --retry --retry-delay --retry-max-time --referer"
    " --proxy --range --interface --dump-header --limit-rate --max-redirs --unix-socket --oauth2-bearer --output-dir"
)


def _curl(words: list[str]) -> bool:
    """One curl can make several requests, each with its own options, separated by --next."""
    requests: list[list[tuple[str, str]]] = [[]]
    for option, value in _arguments(words, "AbcCdDeEFHKmoPQrtTuUwxXyYz", CURL_LONG):
        if option in ("--next", "-:"):
            requests.append([])
        else:
            requests[-1].append((option, value))
    return any(_curl_request(request) for request in requests)


def _curl_request(arguments: list[tuple[str, str]]) -> bool:
    options = {option for option, _value in arguments}
    if options & {"-K", "--config", "-T", "--upload-file", "-Q", "--quote"}:
        return True  # an upload, or a request that is in a file
    if any(option in CURL_FILES and system_path(value) for option, value in arguments):
        return True
    methods = [value for option, value in arguments if option in ("-X", "--request")]
    sends = any(re.fullmatch(r"-d|-F|--data.*|--json|--form.*", option) for option in options)
    method = methods[-1].upper() if methods else "POST" if sends and not options & {"-G", "--get"} else "GET"
    if method in READ_METHODS:
        return False
    urls = [value for option, value in arguments if option in ("", "--url")]
    return method != "POST" or not urls or not all(QUERY_URL.fullmatch(url) for url in urls)


WGET_FILES = frozenset(
    "-O --output-document -P --directory-prefix -o --output-file -a --append-output --save-cookies --hsts-file"
    " --warc-file".split()
)


def _wget(words: list[str]) -> bool:
    long = "--method --post-data --post-file --body-data --body-file --header --timeout --tries --user --password"
    long += " --user-agent --execute " + " ".join(sorted(WGET_FILES))
    methods = []
    for option, value in _arguments(words, "OoaeitTwQPUlARDIX", long, True):
        if option in WGET_FILES and system_path(value):
            return True
        if option in ("-e", "--execute") and not value.strip().startswith("robots"):
            return True  # a line of wget's own configuration, which can set any of the options here
        if option in ("--post-data", "--post-file"):
            return True
        if option == "--method":
            methods.append(value.upper())
    return any(method not in READ_METHODS for method in methods)


# --------------------------------------------------------------------------- databases

# Strings and comments, which hold no statement. MySQL and MariaDB run what is in /*! … */ and /*M! … */,
# and reads '--1' as minus minus 1.
SQL_NOISE = re.compile(r"'[^']*'|\"[^\"]*\"|--(?=\s|$)[^\n]*|/\*(?!M?!)[^*]{0,2000}\*/")
# Escapes, '#' comments, '--' with no space after it and nested comments differ between databases. Where one of
# them appears, what is quoted cannot be told, so nothing is taken out.
SQL_UNSURE = re.compile(r"[\\#]|--(?=\S)|/\*[^*]*/\*")
SQL_READS = frozenset("select show explain with table values describe desc set begin commit rollback end use".split())
SQL_WRITES = re.compile(
    r"\b(insert|update|delete|merge|truncate|drop|alter|create|grant|revoke|into|global|persist|persist_only|call"
    r"|pg_(terminate_backend|cancel_backend|reload_conf|rotate_logfile|promote|switch_wal|drop_\w+|create_\w+)"
    r"|set\s+password|setval|nextval|lo_\w+|dblink\w*|set_config)\b",
    re.IGNORECASE,
)
# The clients' own backslash commands: any but these runs a program or a file, loads data or writes a file.
# What follows is only looked at, not taken, so a second command on the same line is found too.
CLIENT_COMMAND = re.compile(r"\\(?![\\'])([A-Za-z]+|.)(?=([^\n;]{0,1000}))")
CLIENT_READS = re.compile(
    r"d[A-Za-z]*|l|list|z|x|a|t|H|h|\?|G|W|q|c|connect|conninfo|echo|pset|timing|encoding|sf|sv|r|p"
)
COPY_OUT = re.compile(r"\s*(\(.*\)|[\w.]+(\s*\([^()]*\))?)\s*\bto\s+p?stdout\b.*", re.IGNORECASE | re.DOTALL)


def _copy_reads(rest: str) -> bool:
    r"""Whether a \copy only prints: its one target is stdout, outside any quotes."""
    if SQL_UNSURE.search(rest) or "/*" in rest:
        return False  # where a quote ends cannot be told
    bare = re.sub(r"'[^']*'|\"[^\"]*\"", " q ", rest)
    words = re.findall(r"\w+", bare.lower())
    return (
        COPY_OUT.fullmatch(bare) is not None
        and words.count("to") == 1
        and "program" not in words
        and not (SQL_WRITES.search(bare) or EXPANSION.search(rest))
    )


def _client_command_writes(name: str, rest: str) -> bool:
    if name == "g":
        return bool(rest.strip())  # to a file or a program
    if name == "copy":
        return not _copy_reads(rest)
    return CLIENT_READS.fullmatch(name) is None


def _sql_writes(text: str, psql: bool) -> bool:
    if any(_client_command_writes(*match.groups()) for match in CLIENT_COMMAND.finditer(text)):
        return True
    if psql and text.lstrip().startswith("\\") and "\n" not in text.strip():
        return False  # psql reads the whole argument as that command; mysql goes on to the SQL after it
    text = re.sub(r"^\s*\\[A-Za-z]+", " ", text)
    unsure = SQL_UNSURE.search(text) is not None
    if not unsure:
        text = SQL_NOISE.sub(" ", text)
    if SQL_WRITES.search(text) or EXPANSION.search(text):
        return True
    text = re.sub(r"\bstart\s+transaction\b", "begin", text, flags=re.IGNORECASE)
    # A statement that starts with no known read is a write: VACUUM, REINDEX, RESET MASTER, START REPLICA.
    for part in re.split(r";|\\[A-Za-z]+", text):
        first = re.match(r"[\s(]*(\w*)", part)
        word = first.group(1).lower() if first else ""
        if word and word not in SQL_READS:
            return True
        if not word and unsure and part.strip():
            return True  # it starts with a comment that could not be taken out
    return False


def _mysql_name(word: str) -> str:
    """mysql reads --init_command and --loose-init-command as --init-command."""
    name, joined, value = word.partition("=")
    return re.sub(r"^--loose-", "--", name.replace("_", "-")) + joined + value if name.startswith("--") else word


def _sql_arguments(words: list[str]) -> list[tuple[str, str]]:
    if words[0].rsplit("/", 1)[-1] == "psql":
        long = "--command --dbname --host --port --username --file --set --variable --output --field-separator --pset"
        return list(_arguments(words, "cdfFhLopPRTUv", long + " --log-file --record-separator --table-attr", True))
    # A password is only ever attached to -p, so -p takes nothing from the next word.
    long = "--init-command --execute --user --host --port --database --socket --defaults-file --defaults-extra-file"
    words = [_mysql_name(word) for word in words if not re.fullmatch(r"-p.+", word)]
    return list(_arguments(words, "euhPDS", long, True))


def _sql(words: list[str]) -> bool:
    arguments = _sql_arguments(words)
    psql = words[0].endswith("psql")
    for option, value in arguments:
        if psql and option in ("-f", "--file"):
            return True  # the statements are in a file
        if psql and option in ("-o", "--output", "-L", "--log-file"):
            if value.lstrip().startswith("|") or system_path(value):
                return True
        if not psql and re.match(r"--(init|pag|te)", option):
            return True  # a program, a file or a statement of their own
        if option in ("-c", "--command", "-e", "--execute") and _sql_writes(value, psql):
            return True
    return False


NO_STDIN = {
    "psql": frozenset("-c --command -f --file -l --list -V --version --help -?".split()),
    "mysql": frozenset("-e --execute -V --version --help -?".split()),  # here -f is --force and -c is --comments
}
NO_STDIN["mariadb"] = NO_STDIN["mysql"]


def sql_from_stdin(words: list[str]) -> bool:
    """A database client given no statement reads them from stdin, where the line may not show them."""
    given = NO_STDIN.get(words[0].rsplit("/", 1)[-1])
    return given is not None and not given & {option for option, _value in _sql_arguments(words)}


# --------------------------------------------------------------------------- hosts


def _crontab(words: list[str]) -> bool:
    """crontab replaces, edits or removes the table, unless it lists it."""
    options = {option for option, _value in _arguments(words, "u")}
    return "-l" not in options and not options & {"-T", "-V", "--help"}


def _sysctl(words: list[str]) -> bool:
    arguments = list(_arguments(words, "r", "--pattern"))
    # Any start of a long option will do: '--wri' is --write.
    return any(
        option in ("-w", "-p", "-f")
        or (len(option) > 2 and any(name.startswith(option) for name in ("--write", "--load", "--system")))
        or (not option and "=" in value)
        for option, value in arguments
    )


def _account(words: list[str]) -> bool:
    # Only passwd: on Alpine, 'adduser -S' creates a system account.
    return not (words[0].endswith("passwd") and {"-S", "--status"} & set(words[1:]))


# --------------------------------------------------------------------------- argocd and gh

ARGOCD_GROUPS = frozenset("app appset cluster repo repocreds proj account cert gpg".split())
ARGOCD_READS = frozenset(
    "get list diff history logs manifests resources wait can-i get-user-info help get-resource windows".split()
)
ARGOCD_NESTED = frozenset({"actions", "role", "windows"})  # app actions run, proj role create, proj windows add


def _argocd(words: list[str]) -> bool:
    operands = _operands(words, "", "--server --auth-token --config --argocd-context --grpc-web-root-path --core-ns")
    at = next((index for index, word in enumerate(operands) if word in ARGOCD_GROUPS), None)
    if at is None or len(operands) <= at + 1:
        return False
    verb = operands[at + 1]
    if verb in ARGOCD_NESTED and len(operands) > at + 2:
        verb = operands[at + 2]
    return verb not in ARGOCD_READS and verb not in ARGOCD_NESTED


def _gh_api(words: list[str]) -> bool:
    long = "--method --field --raw-field --input --jq --header --template --hostname --preview --cache --repo"
    arguments = list(_arguments(words, "XfFqHtpR", long))
    operands = [value for option, value in arguments if not option]
    fields = [value for option, value in arguments if option in ("-f", "-F", "--field", "--raw-field")]
    from_file = any(option == "--input" for option, _value in arguments)
    if "graphql" in operands[1:2]:
        # GraphQL reads are sent as POST too: what counts is the query, if the line shows it.
        queries = [field.partition("=")[2].lstrip() for field in fields if field.startswith("query=")]
        return from_file or not queries or any(re.search(r"\bmutation\b|^@|[\x00]|^\$", query) for query in queries)
    methods = [value for option, value in arguments if option in ("-X", "--method")]
    method = methods[-1].upper() if methods else "POST" if fields or from_file else "GET"
    return method not in READ_METHODS


def _gh(words: list[str]) -> bool:
    """Merges, workflow runs, API writes and deletes.

    Writing issues and pull requests (create, comment, edit, close) is how an incident is written
    up, so it is not counted: the owner's decision in homelabia#741.
    """
    group, verb = (_operands(words, "R", "--repo") + ["", ""])[:2]
    if group == "api":
        return _gh_api(words)
    return verb == "delete" or (group, verb) in {("pr", "merge"), ("workflow", "run")}


# --------------------------------------------------------------------------- kubectl and systemctl

KUBECTL_OPTIONS = (
    "--namespace --context --kubeconfig --cluster --user --server --token --as --as-group --as-uid --request-timeout"
    " --cache-dir --certificate-authority --client-certificate --client-key --tls-server-name --container --retries"
    " --profile --profile-output --v --vmodule --username --password"
)
KUBECTL_WRITES = frozenset({"run", "debug", "expose", "autoscale"})
SYSTEMCTL_WRITES = frozenset("reset-failed set-property set-default daemon-reexec edit revert".split())


def kubectl_subcommand_writes(head: list[str]) -> bool:
    """Subcommands judged by their place, given the words before '--'.

    'run' and 'debug' are ordinary names for a pod or a namespace, so they only count as the subcommand.
    """
    operands = _operands(head, "nscv", KUBECTL_OPTIONS)
    if operands[:1] == ["cp"]:
        # Into a pod, or over a system file here. A copy out of a pod only reads it.
        return len(operands) > 2 and (":" in operands[2] or system_path(operands[2]))
    if operands[:1] == ["certificate"]:
        return operands[1:2] in (["approve"], ["deny"])
    return bool(KUBECTL_WRITES.intersection(operands[:1]))


def systemctl_subcommand_writes(words: list[str]) -> bool:
    long = "--host --machine --type --state --property --lines --output --signal --root --job-mode --what"
    return bool(SYSTEMCTL_WRITES.intersection(_operands(words, "HMtpnosP", long)[:1]))


PROGRAM_WRITES: dict[str, Rule] = {
    **dict.fromkeys(("cp", "install"), _copy),
    "scp": _scp,
    "rsync": _rsync,
    "curl": _curl,
    "wget": _wget,
    **dict.fromkeys(("psql", "mysql", "mariadb"), _sql),
    "crontab": _crontab,
    "sysctl": _sysctl,
    **dict.fromkeys(
        "useradd userdel usermod groupadd groupdel groupmod adduser deluser passwd chpasswd gpasswd".split(), _account
    ),
    "argocd": _argocd,
    "gh": _gh,
}

# For a line that cannot be parsed, matched against its text: only forms that are hard to mistake for prose.
UNPARSED_WRITES = (
    r"\bkubectl\b.{0,200}\s(run|debug|expose|autoscale)\s+\S+\s+-|\bkubectl\b.{0,200}\scertificate\s+(approve|deny)\b",
    r"\bfind\s.{0,400}\s-delete\b",
    r"\bcrontab\s+(-u\s+\S+\s+)?-r\b",
    r"\bcurl\s.{0,400}(-X\s?|--request[\s=])['\"]?(POST|PUT|PATCH|DELETE)\b",
    r"\bargocd\s.{0,200}\b(sync|delete|rollback|patch)\b",
    r"\bgh\s+(pr\s+merge|workflow\s+run|\S+\s+delete)\b",
    r"\bgh\s+api\s.{0,400}(-X\s?|--method[\s=])(POST|PUT|PATCH|DELETE)\b",
    r"\bsystemctl\b.{0,200}\breset-failed\b",
    r"\bsysctl\s+(-\S+\s+){0,3}(-\S*w|\S+=)|\b(user|group)(add|del|mod)\s",
)
