# sre-harness 0.36.1: `chart.py note --clear`

- Ticket: pgmac-net/homelabia#478
- Found by: the incident charts drill catalog-166 (pgmac-net/homelabia#451)
- Design record: ADR 0031 (amended)
- Date: 2026-12-07

## The problem

`chart.py note` could only add or replace a field. In the drill, a conclusion written in an earlier step could not be removed when only another chart was meant to have one, and the stale conclusion went onto the committed charts page. Leaving `--conclusion` out kept it, and an empty value was refused.

## What changed

- `chart.py note <sha> --clear <field>`, repeatable, for `shows`, `conclusion`, `source`, `title`.
  - Clearing one field and setting another in one call works (`--shows "…" --clear conclusion`).
  - Clearing and setting the same field is refused.
  - A script-recorded `source` or `title` cannot be cleared.
  - Clearing needs an existing record, so a wrong sha never creates an empty one.
  - Clearing what is already empty changes nothing.
  - The output gains `cleared`.
- `chart.py list` and the page need no change: a cleared field reads as never written. The audit log holds the history.
- Gateway prompt and `start-incident`: withdraw with `--clear`, never overwrite with filler.
- ADR 0031 amendment, README row, plugin 0.36.1, gateway 0.24.1. No site schema change.

## Decisions (grilled on the ticket)

1. One `--clear <field>` option, not four flags, and not "empty value clears": an empty value stays an error, so an unset variable cannot wipe a note.
2. Combining rules as above.
3. No "withdrawn" marker on the page.

## Process

pickup-ticket: grilling (3 questions), plan posted and approved, implemented on Sonnet with the tests written first (13 failing, then passing).

Checks: plugin pytest 1281 passed, 13 skipped; ruff, format, pylint, `validate_site`, `check_identifiers` exit 0; gateway pytest 433 passed, pylint exit 0.

## Deviations from the plan

None.

## Rollout (owner)

Merge, bump the pins (sre-catalog `SRE_HARNESS_REF` ×3, ansible `sre_gateway_plugin_version`), run `sre-gateway.yml`.
