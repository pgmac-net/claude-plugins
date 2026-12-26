# `audit.py verify` judges a long command as it was before the log cut it (homelabia#731)

2026-12-26, sre-harness 0.55.21, gateway 0.39.44. Decision record: ADR 0025, amended.

## The problem

The audit log keeps the first 2,000 characters of a command. `verify` judged what was left, which went wrong both ways:

- **False alarm.** The cut fell inside a long `timeline.py add` note. Without its closing quote the line no longer parsed, so the note's prose was searched for commands, and it mentioned some.
- **Missed change.** If the part that was left did parse, a change in the missing part was not reported.

## The change

The hook judges the whole command before the cut and stores `mutations` on the record:

- `total`: how many changes the command makes. `verify` clears a command with none.
- `unseen`: how many of them the log does not show word for word. `verify` reports a command with any, even if what it does show was approved.
- `null` instead of both if the command could not be judged within one second. `verify` reports it.

Only numbers are stored. They are covered by the hash chain like the rest of the record.

Records written before this version have no such field and are judged as they were, so the alarm on an old log stays.

The code that pairs changes with approvals moved from `audit.py` to `unauthorised.py`, as `audit.py` was at its size limit.
