# homelabia#444: an open outage no longer stops security triage (sre-harness 0.33.0)

## Problem

No security triage started from 2026-12-01 to 2026-12-04. The outage record catalog-148 (high iowait on macro) stayed open while its alerts kept recurring, and the gateway held security triage for any open outage conversation. About 15 finding issues sat untriaged and the `security-scanning-triage` SLO fell to 67%.

## Change

- An outage holds security triage back only while it is **being worked**: a turn running or waiting, or activity within `security_triage.outage_quiet_minutes` (new, default 30, 5 to 240). The existing rules stay: one security session at a time, and a free session slot.
- If waiting work is held back for 6 hours in a row, the hub is told once; a security session starting arms the notice again. `/sre status` shows "Held back: ...". The hold time is kept in memory, so a restart re-arms it.

## Decisions (grilling, 2026-12-04)

- Hold only while worked, not a time limit on the record and not removing the gate.
- Keep the 6 hour notice as a safety net for a long, busy outage.

## Deviations from the plan

- "Being worked" does not count an agent merely attached: it is parked after `idle_stop_minutes` (30) anyway, and counting it would let a parked-late agent hold the gate. A running turn, queued input, an indicator or recent activity count.
- The status line reads "Held back: <outage> (for 6h 0m)" rather than a clock time.

## Deploy

Bump `sre_gateway_plugin_version` in ansible and run `sre-gateway.yml` (restarting the gateway briefly interrupts conversations). Bump `SRE_HARNESS_REF` in sre-catalog's workflows.
