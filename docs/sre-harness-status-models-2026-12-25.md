# sre-harness 0.55.13: /sre status shows models and provider usage

Ticket: pgmac-net/homelabia#724 · Branch: `724-status-models`

## Why

Each conversation can run on its own model, but `/sre status` named a model only on the line of a running agent. It did not show the default, a stopped conversation with its own model, or how much of the provider's limits was left.

## What it does

Two sections come between Agents and Health. Example:

```
### Models
Default: `opencode-go/model-a` (OpenCode Go), for questions, security triages and every conversation not listed here
Failover order: `opencode-go/model-b`
Not on the default:
- `tracker-7`: `opencode-go/model-b`, idle
- `a3`: `opencode-go/model-a` now, `opencode-go/model-c` from its next turn, working

### Provider usage
What remains of OpenCode Go's usage:
- weekly: 29% used, ok, resets 2026-12-28 00:00 UTC
```

What each part means is in `plugins/sre-harness/gateway/README.md`, under "Status, release and help".

## Where it lives

All in `plugins/sre-harness/gateway/src/sre_gateway/`:

| File | Part |
|---|---|
| `status.py` | The two sections, from plain facts |
| `commands.py` | `GatewayStatus` gathers the facts |
| `agent_backup.py` | `Agents.remaining_text`, moved from `model_choice.py`; `/incident usage` and status both use it |

## Behaviour changes elsewhere

- `/incident usage` said "the provider does not report it" for Claude Code before its first turn. It now says "not reported since the gateway started".
- `/incident usage` kept showing the old share of a Claude Code window that had since reset. It now says that the window has reset.
- After a switch during a turn, an agent's line and `status` in a conversation named the new model while the old one was still running. They now name both.
- A running quiet security triage's agent line names its model.

## Decisions

1. **No tokens or cost.** They are kept for each conversation, so a sum over the open ones would look like a gateway total without being one. `/incident usage <id>` shows them.
2. **The cause of a switch is not shown.** It is in the conversation and the audit log. Showing it here would need a new stored field.
3. **`/sre status share` includes the limits.** The hub already gets the same percentages in the 80% and 95% warnings.
4. **A shared status names no conversation in Models that the rest of the page does not name.** It counts them. A security triage whose agent is stopped is one example.
5. **No cache.** The limits are asked for once per status, for at most 5 seconds, beside the other sources. If they cannot be read, only that section says so.

## Limits

- A model chosen earlier but since taken off the allow-list is shown until the conversation's next message, when the gateway returns it to the default.
- An answer to a slash command holds four parts of 10,000 characters, and the rest is dropped. A page with 60 open incidents, the longest titles, and full agents, models and usage sections fits. About 120 such incidents did not fit before this change either.

## Process

Picked up, grilled and planned on the ticket. The plan was approved by the orchestrating agent, on the owner's delegation. The rule for a shared status (decision 4) and the check of the page's length were added at approval. There were no other changes to the plan.
