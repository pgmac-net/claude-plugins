# sre-harness: an audit log from each machine (2026-12-26)

Ticket: pgmac-net/homelabia#732. Design: `plugins/sre-harness/docs/adr/0045-each-machine-working-an-incident-commits-its-own-audit-log.md`. Versions: sre-harness 0.55.20, gateway 0.39.43.

## The problem

The gateway opened and triaged an incident, and a person attached from a laptop to make the repair. Each machine kept an audit log. The gateway's was committed. The laptop's was refused, both as an overwrite of the committed file and because the timeline's pins from the other machine did not match it. That log held the only record of the repair.

## What changed

- **Log id.** The first 12 hex digits of the hash of a log's first record.
- **Timeline marker.** Pins now end in ` log=<id>`. Older markers are still read.
- **`audit.py commit`.** The first log is `<incident>.jsonl`, as before. A later one is `<incident>.<log id>.jsonl` on its own branch, with its own images and charts page. Only a log's own pins can refuse it.
- **Notes for the person merging.** The output and the audit pull request say how many pins were compared. They warn when no pin names the log, or when a pin names a log that is not committed.
- **`audit.py verify --check-anchors`** follows the same rules and adds `other_logs` to its result.
- **`incident.py gc`** compares a log with its own committed file. `--discard-spool` refuses a log the timeline has pinned.
- **`attach --reopen`** continues this machine's own log.
- **Mutations in the attach call.** `verify` now also judges a call that has a completion but no attempt.

New modules: `scripts/committed_logs.py` (an incident's logs in the audit repository, and where the next one goes) and `scripts/log_pins.py` (the pin comparison, moved out of `audit.py`).

## Decisions

- The first log keeps the plain name, so existing files and links stay as they are.
- A pin naming a log that is not committed is flagged, not refused, so either machine can commit first.
- A log started on a machine after it committed is still a leftover and is refused (ADR 0028).

## Rolling it out

An older harness does not recognise a marker with ` log=`, so it reads that entry as a plain note and skips its pin. Release the plugin, deploy the gateway, update the laptops, then move the site repository's `SRE_HARNESS_REF`, all close together.

## Deviations from the plan

- `commit --offline` refuses a second log: without the pins, nothing tells it from a leftover.
- When no pin names a log, its start time decides: one that began after the first ended is a leftover.

## Checked

- The full plugin and gateway test suites, ruff and pylint.
- Every log on the site's default branch, read-only: the old and new code agree on all of them.
- The incident that raised this, read-only: the refused log's own pins match, the other pins match the committed log, and it gets a file name of its own.
