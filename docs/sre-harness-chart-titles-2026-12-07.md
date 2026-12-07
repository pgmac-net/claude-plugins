# sre-harness 0.36.2: distinct chart titles

- Ticket: pgmac-net/homelabia#479
- Found by: the incident charts drill catalog-166 (pgmac-net/homelabia#451)
- Design record: ADR 0031 (amended)
- Date: 2026-12-07

## The problem

`chart.py nagios` titled every chart `<host> <service> (<period>)`, whatever its window. Two draws of macro's Load Average were both "macro Load Average (day)" on the charts page, so a `discovery` entry naming a title could not point at one of them.

## What changed

- A Nagios chart's default title carries its window end in the site's time zone: `macro Load Average (day to 07 Dec 20:49)`. A long host or service name is cut, never the window end.
- `chart.py nagios` takes `--title`, as `prom` does.
- A title another image of the incident already has is numbered, ` (2)`, ` (3)`, when the chart is kept; nothing is refused. This covers `note --title` on a shared image. Redrawing an identical image keeps its stored title.
- Every draw prints the stored title.
- Page headings of titled images show the short sha256.
- Gateway prompt, `start-incident` and `create-pir`: cite and match a chart by that title.
- ADR 0031 amendment, README row, plugin 0.36.2, gateway 0.24.2. No site schema change.

## Limits

- The number is in the record and on the page, not drawn into the PNG, which is rendered before it is kept.
- An identical image redrawn with a different `--title` keeps the first title (the output shows it).

## Process

pickup-ticket: grilling (2 questions), plan posted and approved, implemented on Sonnet with the tests written first (8 failing, then passing).

Checks: plugin pytest 1289 passed, 13 skipped; ruff, format, pylint, `validate_site`, `check_identifiers` exit 0; gateway pytest 433 passed, pylint exit 0.

## Deviations from the plan

- The short sha is added to titled images only: an untitled one is already named by its digest.

## Rollout (owner)

One rollout with 0.36.1: merge, bump the pins (sre-catalog `SRE_HARNESS_REF` ×3, ansible `sre_gateway_plugin_version`), run `sre-gateway.yml`.
