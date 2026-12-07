# sre-harness: canvas title, and how images made another way were made (homelabia#482)

sre-harness 0.38.0, sre-gateway 0.26.0. Follow-up to the live charts view (#477, ADR 0032), from the catalog-173 drill.

## Changes

- **Canvas title:** `Charts: <incident id>`, plus `(DRILL)` for a drill. Set on `conversations.canvases.create`. A canvas made without one is renamed once (`canvases.edit`, `rename`) at its next update; `Conversation.charts_titled` records that, so a person's rename stays. A failed rename is logged once and never stops the update.
- **`chart.py note --how`:** the commands that made an image chart.py did not draw. Refused (also `--clear how`) on a drawn chart, whose command chart.py records itself. `chart.py list` gains `how_known`; the charts page shows it as code, "(as the agent stated it)".
- **Live view:** such images show the stated commands and source, marked as the agent's, or "not stated". Same protections as the rest: whole-field scrub redaction, URLs as code, `<` `>` as lookalikes.
- **URL match:** ends before a backtick, quote or closing punctuation (fixes the stray `'`).
- **Guidance:** gateway prompt and start-incident skill ask for `--how` in single quotes.

## Process

Picked up with pickup-ticket; grilled (4 questions); plan approved on the ticket; implemented on Sonnet.

## Deviations from plan

None in behaviour. A shell redirect in a stated command shows as `›` in the view (the #94 angle-bracket rule); the charts page keeps the exact text.

## After merge

Pin bumps (ansible `sre_gateway_plugin_version`, sre-catalog `SRE_HARNESS_REF` x3), run `sre-gateway.yml`, short drill: titled canvas, and a sargraph image showing how and source.
