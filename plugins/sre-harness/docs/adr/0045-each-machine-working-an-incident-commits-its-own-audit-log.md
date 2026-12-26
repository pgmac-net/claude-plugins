# Each machine working an incident commits its own audit log

An incident can be worked from more than one place: the gateway opens and triages it, and a person attaches from a laptop to make the repair. Each machine keeps its own hash-chained log. ADR 0028 allowed one committed log per incident, so the second could never land: `commit` refused it as an overwrite of the first, and every timeline pin taken from the other machine read as a mismatch. In the case that raised this, the refused log was the only record of the change that ended the incident (homelabia#732).

**A log has an id: the first 12 hex digits of its first record's SHA-256.** Nothing new is stored. A log from before ids has one, and a reopened log keeps its id because it is restored byte for byte.

**A timeline pin names its log.** The marker gains ` log=<id>` after `n=`. `check_anchors` then follows these rules:

- A pin that names this log must match it, or `commit` refuses, as before.
- A pin that names another log cannot fail this one. It is counted, with whether that log is committed and matches.
- A pin from before pins named a log must match this log or one already committed for the incident, or `commit` refuses.

**The first log committed keeps the plain name; a later one carries its id.** The first is `<incident>.jsonl` on branch `audit/<incident>`. A later one is `<incident>.<log id>.jsonl` on `audit/<incident>.<log id>`, with its own images folder and charts page. The second never touches the first, whether that is merged or still waiting for its pull request. Existing files, links and branches do not change.

**ADR 0028 still holds for each log.** A committed log is only ever extended. A spool started after the commit is still a leftover, not a second log. `commit` refuses another log when this machine has already committed or cleared one for the incident, or when no pin names the log and it began after the first ended. `commit --offline` reads no pins, so it never commits a second log. `gc` clears a log only when its own file is merged. `gc --discard-spool` refuses a log the timeline has pinned, and says to commit it. `attach --reopen` continues the log this machine's tombstone names.

**What cannot be confirmed is said, not refused.** `commit` goes ahead, and warns in its output and in the audit pull request, when no pin names the log or when a pin names a log that is not committed. The other machine may simply not have committed yet, and refusing would make the order matter. The cost: replacing a log's first record gives it a new id, so its old pins no longer refuse it. They then name a log nobody can produce, and the pull request says so to the person who merges it. As ADR 0028 says of its own wording, this is a record kept by a cooperating agent, not a defence against a hostile one.

**The call that attaches is judged too.** Capture starts when the attach call completes, so that call has a completion and no attempt, and `verify` looked only at attempts. Anything else done in the same call went unreported. A completion with no attempt now stands for its call.

**Considered.** Joining the logs into one file: the chains are independent, so a joined file verifies as neither. Naming every file by log id: it would change every existing link and leave two conventions. Naming by host or user: it puts a machine's name in the record, and one machine can hold two logs over time. Refusing until every named log is committed: two machines would each wait for the other.
