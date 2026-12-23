# sre-harness: OpenCode Go's limits in `/incident usage`

Date: 2026-12-23. Ticket: pgmac-net/homelabia#669. Decision record: the usage paragraph of `plugins/sre-harness/docs/adr/0041-…`.

`/incident usage` showed each incident's tokens and cost, but for an OpenCode Go account it said the provider does not report what remains. It does: `GET https://opencode.ai/inference/go/v1/usage` ([documentation](https://opencode.ai/docs/console/go/)), with the key the gateway already holds.

## What it shows

```
What remains of the account's usage:
- 5-hour: 0% used, ok, resets 2026-12-23 04:16 UTC
- weekly: 25% used, ok, resets 2026-12-28 00:00 UTC
- monthly: 32% used, ok, resets 2027-01-19 05:17 UTC
```

These are shares of the plan's allowance. The endpoint does not give a dollar balance.

## How it behaves

- One lookup each time a responder runs the command. Nothing polls and nothing is cached.
- The address is derived from `SRE_GATEWAY_OPENCODE_BASE_URL`, so the key goes only to the configured host. Redirects are not followed.
- A failed lookup, or one over 5 seconds, still shows the tokens and cost, with "the limits could not be read just now". The log has the HTTP status or the error's type, never the key.
- A limit that is missing or malformed in the answer is left out.
- Claude Code is unchanged: its windows are still those last heard in a turn. Pi still reports nothing, also when it runs an OpenCode Go model.

## Decisions

- Limits show in the command only. Warning before a limit is reached is a separate ticket, pgmac-net/homelabia#700.

## Deviations from the plan

- The `Limit` record moved from `agent.py` to `models.py`, because `agent.py` already imports `models.py`.
- The plan named a changelog entry; this plugin has no changelog, so only the versions changed (plugin 0.52.0, gateway 0.37.0).
