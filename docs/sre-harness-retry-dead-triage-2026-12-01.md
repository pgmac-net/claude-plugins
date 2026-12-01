# sre-harness 0.32.0: an alert behind a dead triage is triaged again

Ticket: pgmac-net/homelabia#403 (from #295) · Branch: `403-retry-dead-triage` · ADR: 0018, amended

## Why

0.29.3 stopped an unattended triage that died before opening a record (a usage limit, say) from holding back new work, by expiring it after 60 minutes. The alert it was started for stayed in the runner's `seen` list, so nothing ever looked at it again. Seen 2026-11-30 22:34 on k8s03 Load Average.

## What it does

When such a triage expires, its alerts are released. The next poll starts a new triage for each one that is still unhandled in the same state. A recovered, acknowledged, downtimed or changed problem is not retried.

| Expiry | Next try | Lands at about |
|---|---|---|
| 1st | at once | 1 hour |
| 2nd | 2 hours later | 4 hours |
| 3rd | 4 hours later | 9 hours |
| 4th | none: the hub is told once | |

A responder's first message in the dead thread cancels the retries still waiting for its alerts. A retry that has already started carries on, and its hub post links the earlier thread. With an incident open a due retry is relayed into it like any alert. A due retry is not held by the service cooldown; a new alert for the same service still is.

How to read it in practice: "Security triage" is separate; this is the "Unattended triage" section of `plugins/sre-harness/gateway/README.md`. `/sre status` counts an alert whose retry is due as next to start.

## How it is built

| Part | Where |
|---|---|
| Keys of the alerts a triage was given | `Conversation.alerts` in `store.py`, set in `gateway.py`, relayed ones too |
| Counts, waits, release, cancel | `RunnerState.retries` in `runner.py`, saved in `runner.json` |
| Expiry releases; hub notice; retry post | `stalled.py` |
| A due retry skips the cooldown | `due` in `scripts/alerts.py` `select` and `triage_counts` |

## Decisions (grilled 2026-12-01)

1. Three retries, growing waits (0, 2h, 4h from each expiry). A usage limit can last about 5 hours, so a flat wait could spend every try inside one limit.
2. A responder's message in the dead thread cancels pending retries; a started retry links the earlier thread.
3. A retry is handled like any alert: relayed into an open incident. Whether a relayed alert gets its own record stays with sre-catalog#123.

## Deviations from the plan

- Version 0.32.0 (gateway 0.20.0), not 0.31.0: main moved to 0.31.0 with claude-plugins#83 while the plan was being approved.
- `/sre status` (new in 0.31.0) reads the same state, so its counts exclude a due retry from "triaged" and treat it as next to start. The plan did not name it.
- Only a conversation started by the alert source records alerts. A person's incident that an alert is relayed into never expires, so it records none.

## Limits

- Triages that died before 0.32.0 hold no keys and are not retried.
- Each retry spends usage; the cap is the three tries.
- Counts are per alert key (host, check and state-change time). A problem that changes state is a new alert with a fresh count, as before.

## Rollout

1. ansible: gateway pin to 0.32.0.
2. sre-catalog: `SRE_HARNESS_REF` in its three workflows.
3. No site settings change. The state file gains a `retries` key; an older gateway ignores it.
