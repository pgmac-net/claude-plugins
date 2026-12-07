# homelabia#473: limits and outages no longer use up an issue's attempts (sre-harness 0.34.0)

## Problem

On 2026-12-06 seven finding issues (#460, #461, #464 to #468) were given up on. Their sessions each ended in seconds with `API error 429, api_error`, before the agent called a tool, yet each counted as an attempt, so three hourly retries gave the issues up. The security-triage SLO fell to 74% over seven days (objective 95%).

## Change

- A security session that ends in an error **before its first tool call** (an *unread session*) gives its issues' attempts, its place in today's daily count and its project's cooldown back.
- Security triage then **pauses** for 1 hour, then 2, then 4 (capped) on repeated failures. A session that calls a tool ends the pause. The hub gets one notice per pause, and `/sre status` shows "Paused until HH:MM". The pause is kept in memory, so a restart tries again.
- A given-up issue is tried again **7 days after its last attempt** (`last_attempt` in `security.json`). One with no time kept, such as those from before this release, is tried again at once, so the seven issues are retried when this deploys.
- An error after a tool call still counts, and three still give up.

## Decisions (grilling, 2026-12-07)

1. Not counted: a session with no tool call, not a parse of error text, so overload, 5xx and sign-in failures are covered too.
2. A global pause that doubles, not a per-project cooldown alone.
3. Expiry after 7 days, not a new `/sre` command.
4. Old give-ups with no time expire at load.

## Notes

- The test fake driver now ends a turn on a scripted `TurnEnd`, as the real driver emits exactly one. Before, an automatic error-free `TurnEnd` overwrote a scripted error.
- Urgent batches use the same refund and pause, judged after the first turn.

## Deploy

ansible `sre_gateway_plugin_version` and `sre-gateway.yml` (restarts the gateway), then sre-catalog `SRE_HARNESS_REF` in the three workflows. No site keys change.
