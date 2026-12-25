"""The options of the programs the read-only judge knows, read as each program reads them (homelabia#723, ADR 0040).

Every rule of read_only.py about a program's arguments starts from this one reading. It errs strict: an option that
is not listed is refused, which becomes an approval request.
"""

from __future__ import annotations

from dataclasses import dataclass, field


class Refused(ValueError):
    """The line cannot be shown to be read-only; the message says why."""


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
