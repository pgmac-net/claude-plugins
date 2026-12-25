# sre-harness: code refactor

Date: 2026-12-25. Ticket: pgmac-net/homelabia#717. Decision record: `plugins/sre-harness/docs/adr/0044-…`. Where each thing lives now: "How the code is organised" in `plugins/sre-harness/gateway/README.md`.

The harness does what it did before. Its code is easier to find, change and test. The chat gateway was one class made of 12 mixins that could all reach into each other; it is now a small class that holds one object per feature.

## Decisions

Put to the owner on 2026-12-25:

- Code only. Prompts, skills and performance stay with pgmac-net/homelabia#601, which needs its own evals.
- One feature per pull request, each merged on its own, with a production deploy and a drill at four checkpoints.
- Defensive code goes only where it is provably unneeded. Code that guards approvals, redaction, secrets, the audit log or file permissions stays, and the order in which an approval is decided does not change.
- In ansible, only the finished migration code goes. The budget check (pgmac-net/homelabia#626) and pgmac-net/homelabia#627 stay separate.

## What changed

| Batch | Pull requests | What |
|---|---|---|
| 1 | #131 to #133 | Dead code removed, repeated helpers shared, one server module for the probes |
| 2 | #134 to #139 | Timeline graphic, charts view, image sharing, busy, stalled triage and usage warnings became objects |
| 3 | #140 to #145 | Moved scripts, auto-approve, backup agent, model choice, commands and security triage became objects. No mixins left |
| 4 | #147 to #149, #153 | Questions, unattended triage and the incident lifecycle left `gateway.py`; the systemd user unit went |
| ansible | ansible#485, ansible#486 | The finished moves of the probes and the gateway to containers |

`gateway.py` went from 988 lines to 713. There is about as much code as before: this moved and separated it, and did not shrink it much.

One deliberate change: every private-file writer now uses the strictest checks that existed, including refusing symbolic links.

## How each step was checked

- What a test asserts did not change. Tests were only pointed at the moved code.
- For #141, #143 to #145 and #147 to #149, the moved code was also broken on purpose in a scratch copy, 5 to 14 ways each, to see whether a test noticed. Where none did, a test was added. The gaps this found were in what the tests covered, never in the code: for example, nothing tested that a secret in an incident title, an alert or a question is redacted in the hub.
- The drills found what tests could not.

## Found on the way

- pgmac-net/homelabia#719, fixed in #146: date formats and redacted logins blocked an incident's audit log.
- Filed: pgmac-net/homelabia#718, pgmac-net/homelabia#721, pgmac-net/homelabia#722, pgmac-net/homelabia#723, pgmac-net/homelabia#725.

## Deviations from the plan

- Two small modules that the plan did not name: `permissions.py` (#141), which holds the order in which a request is decided, and `slots.py` (#144), which counts the agents in use.
- #146 was an unplanned fix, because the bug blocked closing a real incident.

## Rolling back

Pin an earlier image. The gateway and the probes can no longer go back to being user services.
