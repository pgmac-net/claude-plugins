# sre-harness 0.36.3: the redraw command carries `--title`

- Ticket: pgmac-net/homelabia#480
- Found by: the re-drill catalog-169 (pgmac-net/homelabia#451)
- Design record: ADR 0031 (amended)
- Date: 2026-12-07

## The problem

The charts page's "How it was made" command left out `--title`. For `prom` the title is drawn into the image, so rerunning the command gave a different picture; for `nagios` it gave the default title instead of the page's heading.

## What changed

- The command carries `--title <shell-quoted title>` when one was given, for `prom` and `nagios`. Default titles are already reproduced by the command.
- It uses the title as given, not the numbered one. When numbering changed a title, the record keeps it as `given_title` and the page adds "Numbered on this page: the title "…" was already used." This covers `note --title` on a shared image; `--clear title` removes both.
- A redraw of an identical image keeps the first command and window along with its title.
- Both fields are redacted like the rest of the provenance. No site schema change; the gateway is unchanged.

## Process

pickup-ticket: grilling (1 question), plan posted and approved, implemented on Sonnet with the tests written first (6 failing, then passing).

## Deviations from the plan

- Keeping the earlier command and window on a same-sha redraw was not in the plan: without it the command could name a title the heading does not have.

## Rollout (owner)

Merge, bump the pins (sre-catalog `SRE_HARNESS_REF` ×3, ansible `sre_gateway_plugin_version`), run `sre-gateway.yml`. Committed pages are not rewritten.
