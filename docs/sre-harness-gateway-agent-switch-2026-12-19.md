# sre-harness 0.41.2: gateway starts fresh sessions after an agent switch

- Ticket: pgmac-net/claude-plugins#100
- PR: pgmac-net/claude-plugins#101
- Branch: `100-pi-stale-session`
- Notion: [claude-plugins#100: gateway starts fresh sessions after an agent switch (sre-harness 0.41.2)](https://app.notion.com/p/43b524b4a07781408c2ae5486ad5cd89)
- Date: 2026-12-19

## The problem

After switching an existing gateway from Claude Code to Pi, any conversation opened under Claude Code kept its old `session_id` in `conversations.json`. Pi received `--session <claude-code-uuid>`, exited before answering `get_state` with `No session found matching ...` on stderr, and the gateway reported only `Pi did not start: the agent exited` after three retries. Pi stderr was logged only at `DEBUG`, so the default `journalctl` output hid the cause.

## What changed

- **Session ownership.** `Conversation.session_agent` records which gateway agent owns `session_id`. On start, a session ID owned by a different agent (or with no recorded owner from legacy files) is cleared and persisted, so a fresh session starts. `Settings.agent` is passed from `Config.agent`; session IDs are remembered with their owner on start, park and turn end.
- **Pi resume fallback.** `PiDriver.start(resume)` retries once without `--session` when a resume attempt fails before startup completes, cleans up the failed process/tasks, and keeps the new session ID. If the fresh start also fails, the error includes both the fallback detail and the original resume failure.
- **Startup stderr.** Pi stderr is still streamed at `DEBUG`; a bounded tail (last 20 lines / 4 KiB) is captured per attempt, included in the `Pi did not start` error (scrubbed when posted to chat), and logged at `WARNING` on failure. Healthy starts stay quiet at warning level.
- **Tests.** Gateway tests cover same-agent resume, both agent switch directions, legacy records without an owner, and store round-trip. Pi tests cover successful and failed resume fallback, stderr surfacing, and single-attempt failures without resume.
- **Version/docs.** `sre-harness` 0.41.2, `sre-gateway` 0.28.1; gateway README documents agent-owned sessions and startup stderr behaviour. No site schema change.

## Decisions (grilled on the ticket)

1. Record the owning agent per conversation (`session_agent`) rather than a global file-level agent; legacy conversations with no owner start fresh once.
2. Add a broad Pi resume fallback: retry once without `--session` on any startup failure during a resume attempt, rather than matching Pi's error wording.
3. Keep the bounded stderr tail in startup errors and warning logs on failed attempts only, while maintaining `DEBUG` streaming for healthy starts.

## Process

pickup-ticket: grilling (3 questions), plan posted to the ticket and approved, implemented on DeepSeek V4.1 Flash rather than the planned Opus (model switch declined and noted on the ticket).

Checks:
- Gateway pytest: 500 passed.
- Gateway pylint: 10.00/10, exit 0.
- `ruff check .` and `ruff format --check .`: clean.
- `check_identifiers.py`: clean.
- Full plugin pytest: 1428 passed, 13 skipped.

## Deviations from the plan

None in behaviour. Implementation ran on DeepSeek V4.1 Flash instead of the planned Opus because the model switch was declined.

## Rollout (owner)

1. Merge PR #101.
2. Bump `sre_gateway_plugin_version` in ansible to the merged plugin commit (and update any site-pinned `SRE_HARNESS_REF` pins), then run `sre-gateway.yml`.
3. Send a message in the affected incident channel, or run a drill, to confirm Pi starts a fresh session and no stale `session_id` error appears.
4. Existing conversations opened under Claude Code will start fresh sessions on first use under Pi; no manual `conversations.json` edit is needed.
