# sre-harness: warn before the agent's account reaches a usage limit

Date: 2026-12-23. Ticket: pgmac-net/homelabia#700. Decision record: "Warning before a limit" in `plugins/sre-harness/docs/adr/0041-…`.

When the account the gateway's agent runs on reaches a usage limit, every agent on it stops answering, and failover deliberately does not help. The first sign was a failed turn. The gateway now warns first:

> OpenCode Go's weekly limit is 82% used. It resets 2026-12-28 00:00 UTC. When a limit is used up, agents stop answering until it resets.

## How it behaves

- **When:** as an agent starts and after each turn, in the background. It never delays a turn. There is no timer.
- **Levels:** 80% and 95%, once each per limit until that limit resets. A jump past both says only the 95% one. A limit already used up counts as past 95%.
- **Where:** the main channel, and the incident where it was found. Work in a main-channel thread, and unattended security triage, warn in the main channel only.
- **Agents:** OpenCode Go is asked, with the lookup `/incident usage` uses. Claude Code's limits are the ones it reported in the turn. Pi reports none.
- **Failures:** limits that cannot be read give a log line and nothing in chat. A warning that could be posted nowhere is tried again at the next check.
- **Memory:** `limit-warnings.json` in the gateway's state directory. If it cannot be read it is treated as empty: at worst a warning is repeated.

There is nothing to configure.

## Known gaps, accepted

- One long turn can reach a limit before the next check.
- Use of the account outside the gateway is noticed only when an agent next runs.

## Decisions

Put to the owner on 2026-12-23: check around agent work rather than on a timer; 80% and 95%; main channel and incident; Claude Code as well as OpenCode Go.

## Deviations from the plan

- A check asked for while another runs is run once afterwards, not dropped. Dropping it could have lost the check of a short turn that ended during the start's lookup.

## Checked

Only tests have produced a warning so far: the highest limit was at 32% on the day.
