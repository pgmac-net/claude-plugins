# sre-harness: move an incident to a backup agent when the provider fails

Date: 2026-12-24. Ticket: pgmac-net/homelabia#668. Decision record: `plugins/sre-harness/docs/adr/0043-…`. How to use and configure it: "The backup agent" in `plugins/sre-harness/gateway/README.md`.

When OpenCode Go fails completely, the incident gets a **Continue on Claude Code (sonnet)** button and a menu of Claude's other models. A responder decides; the gateway never moves an incident by itself. `/incident model claude-code/sonnet` does the same at any time, and `default` goes back.

## Decisions

Put to the owner on 2026-12-24:

- Ask first, rather than move automatically.
- Use the existing Claude subscription token; an API key is pgmac-net/homelabia#625.
- Offer it for outages, sign-in failures and usage limits.
- A moved incident stays moved until a responder moves it back.
- Sonnet by default, and selectable like OpenCode Go's models.
- A gateway-wide switch is separate: pgmac-net/homelabia#713.

## Deviations from the plan

- A security triage that has not opened an incident gets no offer: its source tries it again.
- If Claude Code fails too, the message is kept and the incident is told how to go back.
- A closed incident cannot be moved to the backup.

## Found on the way

- The reference `compose.yaml` did not pass `SRE_GATEWAY_MODELS` or `SRE_GATEWAY_FALLBACK_MODELS`, so setting them in the container did nothing since 0.50.0. It passes them now.

## Not yet proven

Only tests have used it. After the deploy, a drill incident should be moved there and back, which also proves the token. The offer after a real failure waits for one.
