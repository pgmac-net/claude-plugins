# sre-harness 0.51.0: each incident chooses its model (homelabia#657)

- **Ticket:** pgmac-net/homelabia#657
- **PRs:** pgmac-net/claude-plugins#121 (plugin 0.51.0, gateway 0.36.0); pgmac-net/ansible#468 (env vars; the pin bump follows the merge)
- **Decision record:** ADR 0041, `plugins/sre-harness/docs/adr/0041-each-conversation-chooses-its-model-within-the-gateway-agent-and-fails-over-on-the-models-fault-only.md`

## What changed

Responders can change the model one incident runs on, live, from Slack. Other incidents are untouched. They can also see which model is in use and what it has cost. When a model fails, the gateway can move to another.

- `/incident model` in an incident's channel shows:
  - the current model;
  - the failover order;
  - the allowed models, with prices, as text and as an ephemeral select menu.

  `/incident model <model>` switches, and `default` goes back to the default. In another channel, name the incident with the id from `/sre status`: `/incident model <id> [<model>]`.
- `/incident usage [<id>]` shows tokens and cost by model, and what remains of the account where the provider reports it. Only Claude Code's rate-limit windows are reported.
- `status` in a conversation, and every agent line of `/sre status`, name the model.
- New environment variables:
  - `SRE_GATEWAY_MODELS`: the allow-list. Without it, the provider's models that can call tools are offered.
  - `SRE_GATEWAY_FALLBACK_MODELS`: the failover order, which must be within the allow-list.

## How it works

- **Per conversation, within the gateway agent.** The choice is stored on the conversation record (`model`, `model_agent`), so it survives a park, a resume and a restart. The driver factories take a `model` argument. A switch stops an idle agent at once, and its next message restarts it on the new model with its history. A working agent finishes its turn first.
- **Stale choices.** A model that is no longer allowed, or that belongs to another agent, falls back to the default on the next start, with a notice.
- **Failover.** Each driver marks a failed turn `model_failed` when the model is at fault: not found, overloaded, a 5xx, a timeout. A usage limit, rate limit, auth error or billing error is never marked. `turn_with_failover` moves to the next untried fallback, records it, says so, and sends the message again with a note. If every fallback fails, the message is kept for the next one.
- **Audit.** A `model_change` event (`scripts/gateway_audit.py`) records from, to, cause (`responder`, `failover` or `stale`), who for a responder's change, and the provider's error for a failover, redacted.
- **Usage.** `TurnEnd` carries `tokens_in` and `tokens_out`. Claude's `total_cost_usd` is a running total per connection, so the driver reports the difference for each turn. Claude's `RateLimitEvent` becomes a `Limit` event.
- **Model lists.**
  - OpenCode Go: `GET /models`, filtered to models that can call tools (32 of 40 today).
  - Pi: `pi --list-models`.
  - Claude Code: the `opus`, `sonnet` and `haiku` aliases.

  Lists are cached for 10 minutes.
- **Menu.** Platform-neutral `Menu`, `Choice` and `Pick` types are in `chat.py`; the Slack blocks are in `slack_menu.py`. A pick is checked again when it arrives: that the user is a responder, the conversation is still open, and the model is still allowed.

## Process

Picked up and grilled with the user on 2026-12-22, in 8 decisions:
1. Model only, not agent.
2. Command syntax and incident lookup.
3. Allow-list in an environment variable, not `site.yaml`.
4. Any responder may switch.
5. Next-turn effect, kept across restarts.
6. Sticky, same-provider failover that never triggers on a 429.
7. A separate `usage` verb.
8. A select menu with text alongside.

The plan was posted to the ticket and approved, then implemented on Opus. Mid-way, `main` moved to 0.50.0 (#120, the alerting probe). It was merged into the branch with no conflicts, so this release is 0.51.0.

## Deviations from the plan

- The audit record lives in a new `scripts/gateway_audit.py`, not `audit.py`, which would have gone over pylint's 1000-line limit. For the same reason, the Slack menu blocks went into `slack_menu.py`.
- Failover reacts to failed turns only, not to agent start failures. A start failure is not model-specific: the existing start retries cover it.
- Claude Code's list without an allow-list is its three aliases, because the CLI lists no models without a live session.
- An Ansible PR for the environment variables was raised now. The `sre_gateway_plugin_version` pin bump waits for the plugin merge SHA.

## Checks

- ruff check and format: clean.
- pylint: exit 0 for the gateway (`src tests`) and the plugin (`scripts probes tests`).
- Gateway pytest: 689 passed, 59 of them new. Plugin pytest: 1808 passed, 13 skipped.
- `validate_site.py` on the template: valid. Identifier scan: clean.
- The live OpenCode Go model list was read with prices.
- The Ansible templates were rendered with `trim_blocks`, with the lists set and unset.

## Follow-ups

- Cross-provider or cross-agent failover: a cold start on another agent.
- What remains of the OpenCode Go account's balance, if an endpoint turns up.
- After merge:
  1. Bump the Ansible pin and choose the lists.
  2. Deploy.
  3. Run a drill: switch by menu and by text, check `status` and `/incident usage`, restart and confirm the choice is kept, then force a failover.
