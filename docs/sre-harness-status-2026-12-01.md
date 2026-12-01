# sre-harness 0.31.0: status, release and help without an agent

Ticket: pgmac-net/homelabia#397 · Branch: `397-sre-status`

## Why

Every way of asking the harness what is going on needed an agent. When Claude is down or its usage is spent, that is exactly when people want to know how many alerts and incidents are open and what the agents are doing.

## What it does

`/sre status`, `/sre status share`, `/sre release <id>`, and `help` on both `/sre` and `/incident`, answered by the gateway's own process. How to use them and what each section means: "Status, release and help" in `plugins/sre-harness/gateway/README.md`.

## Where it lives

| File | Part |
|---|---|
| `gateway/src/sre_gateway/commands.py` | The commands, the facts they gather, release |
| `gateway/src/sre_gateway/status.py` | Facts to Markdown; no chat, agent or network |
| `scripts/incident_summary.py` | Which issues are incident records |
| `scripts/alerts.py` | `overview()` and `triage_counts()`; `parse()` now uses `overview()` |

## Decisions (grilled 2026-12-01)

1. `/sre status` rather than a new command: no Slack change. Exact match only. `/incident status` is an alias because it used to start an incident titled "status"; `help` had the same trap.
2. Only the asker sees it, with `share` to post it. Responders only, except help, which holds no site data.
3. Three states: active, awaiting close, closed. The phase is read only on open records, as many are closed at an earlier one.
4. Alerts are read live, not from the last poll, and handled ones are counted so an acknowledgement cannot hide a fault.
5. Release is for idle agents only, with no force: a turn stopped part way can leave a command's outcome unknown.
6. SLOs, action items, CVE counts and a command-line version are left out.

## Found on the way

- A slash command's answer goes to its own response URL. `chat.postEphemeral`, used for other notices, cannot reach a channel the app is not in.
- Between an agent starting and its turn beginning, `busy` is still false, so release also checks the working indicator.
- `gateway.py` was two lines under pylint's limit; the in-conversation `status` moved to `commands.py`.

## Deviations from the plan

- The plan's `desk.py` and `help.py` are one module, `commands.py`: "desk" already means the security desk.
- Handled alerts with notifications off are counted too. The plan named only acknowledged and in downtime, which would have hidden them.
- A title is shown for every incident, including security ones, when a status is shared. The hub already gets each title when an incident opens.
