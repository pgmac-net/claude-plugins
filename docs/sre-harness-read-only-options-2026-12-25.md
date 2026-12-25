# sre-harness: option parsing in the read-only judge is strict

Date: 2026-12-25. Ticket: pgmac-net/homelabia#723. Decision record: `plugins/sre-harness/docs/adr/0040-the-gateway-runs-read-only-shell-commands-without-asking.md`, amended.

The gateway runs shell lines that only read without asking a responder. The judge that decides this had a rule for each option known to be risky. It now works the other way round: each program has a list of options that only read, and an option that is not on it asks.

## What changed

- **One table, one reading.** `GETOPT` in `scripts/read_options.py` says which options each program takes, which take a value and which name a file. Every rule starts from that reading, so two parts of the judge cannot disagree about what a word is.
- **Files named by options are checked** against the deny rules, however the option is written.
- **`printf`** takes a literal format of text and conversions that print.
- **`date`** asks when an operand is not a `+format`.
- **Globs** may only be `*` or `?`, in the name of a file to read. One that could match a protected file asks, whether or not that file exists.
- **Links inside a directory** are no longer followed without asking: `diff` of directories and `grep -R` ask.
- **`git`** has its own list of options, and the whole repository is checked, not only the folder it runs in.
- **The shell's directory** becomes unknown after a line that starts with an assignment, and `cd` asks for a path with `..` or a quoted `~`.

Nothing that asked before runs now. Some rare options, and abbreviated long options, ask where they did not.

## How it was checked

- Table-driven tests: every file option of every listed program in every spelling, every letter that is not listed, and values that look like options.
- The table was compared with `--help` of the GNU tools in the gateway's base image.
- The 266 past approval requests in the replay fixture were judged again. None went from asking to running. Three went from running to asking, all of them globs.
- Generated command lines were judged by the old and the new version: none went from asking to running.
