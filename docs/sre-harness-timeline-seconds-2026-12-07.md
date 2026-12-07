# sre-harness 0.35.1: seconds and exact totals in the timeline graphic

- Ticket: pgmac-net/homelabia#476 (follow-up to #450)
- Design record: amendment in `plugins/sre-harness/docs/adr/0030-…`
- Date: 2026-12-07

## Problem

The first live drill (sre-catalog#163) lasted about five minutes. Every tick on the time axis read `18:22`, short phases showed `0m` or `1m`, and the legend's phase totals added up to 6m against a 5m header.

## Change

`plugins/sre-harness/scripts/timeline_graphic.py` only; the gateway is unchanged.

- Durations under 10 minutes show seconds (`35s`, `4m05s`); from 10 minutes up they are unchanged.
- Legend phase totals use cumulative rounding: each band edge is rounded as a time from Detected, so the totals add up exactly to the header. The unit is seconds only while the whole incident is under 10 minutes.
- The axis uses matplotlib's `AutoDateLocator` and `ConciseDateFormatter` in the site timezone, with second ticks written `:30` and the date written once beside the axis.

## Process

pickup-ticket: grilling (3 questions), plan approved on the ticket, implemented on Sonnet, tests written first.

A replay of the drill's timings now reads 27s + 10s + 8s + 4m39s = 5m24s.

Checks: plugin pytest 1234 passed, gateway pytest 424 passed, ruff and pylint clean (exit 0), `check_identifiers` clean.

## Deviations from the plan

None. The planned "tick labels differ" test asserts that *neighbouring* ticks differ: clock times legitimately come round again (`:30` each minute, `06:00` each day).

## Not addressed

When several milestones fall within seconds of each other on a much longer axis, their leader lines pass behind neighbouring label boxes. The labels stay readable.
