# sre-harness: more harmless reads run without asking

Date: 2026-12-25. Ticket: pgmac-net/homelabia#723. Decision record: `plugins/sre-harness/docs/adr/0040-the-gateway-runs-read-only-shell-commands-without-asking.md`, amended.

The gateway runs shell lines that only read without asking a responder (ADR 0040). In a drill, 27 calls were still approved by hand and only one of them changed anything outside the incident's own records. The ticket named four forms that asked for no good reason.

## What changed

| Form | Now |
|---|---|
| A harness read with a redirect or a pipe, or joined by `;` | Runs, for scripts that only read |
| `TZ=Area/City` before a listed program | Runs |
| Any other variable before a command | Asks |
| A `for` loop | Asks; the prompt says to repeat the command with `;` |

**Harness reads:** `kube_read.py`, `slo.py status`, `slo.py check`, `incident.py status`, `audit.py show`, `audit.py verify`, `catalog_check.py`, `validate_site.py`. The script must be named by its real full path, with no option of `uv` before it and no `cd` earlier in the line.

`date -d <when>` also no longer asks when the shell's directory is unknown: its value is a date, not a file.

This builds on the stricter option parsing described in `docs/sre-harness-read-only-options-2026-12-25.md`.

## Narrower than the ticket

- **Harness scripts that write a record still ask when piped**, though they run unasked alone. The audit log and the chat line call an automatic approval "read-only", and that has to be true.
- **`timeline.py` is left out whole**, because a question may not call it. `autonomy.py match` is left out because it can write to the audit log.
- **Loops are left out.** At most 3 of 266 past requests would gain, and it would need `$` in a scanner that refuses every `$`.

## How the table was checked

Each script was read for what it writes with every option the judge accepts. None writes incident state, the audit log, a snapshot or anything on GitHub. `--site` and every other option that takes a path are refused. `kubectl` keeps a local cache of what the API server offers, as it already does when `kube_read.py` runs alone.

The 266 past requests were replayed: five verdicts changed, all harness reads, each read by hand, and no mutation passes.

## Deviations from the plan

- The work was split in two. The gaps found on the way are closed in a change of their own, which this one is built on.
- `TZ=` is not accepted before `echo` or `printf`, which are part of the shell.
- The options of the harness reads are limited by the judge as well as by the scripts.
