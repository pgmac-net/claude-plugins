# sre-harness 0.43.2: the alerting probe mounts the Nagios var directory

Ticket: pgmac-net/homelabia#647 · Branch: `647-alerting-probe-var-dir` · PRs: pgmac-net/claude-plugins#110, pgmac-net/ansible#454

## Why

From the probe stack's cutover (homelabia#504, 2026-12-17 10:44 UTC), the monitoring SLO "Get alerted when something breaks" read 100% failure: `slo:sli_error:ratio_rate5m` = 1.0 for more than 52 hours, the budget was exhausted, and its freeze covered monitoring and network-edge. Alerting itself was fine: the hourly canary reached Slack `#sre-canary` every hour at :17.

## Cause

`probes/compose.yaml` gave `alerting-probe` Nagios' `status.dat` as a single-file bind mount. Nagios 4.5 writes the status to a `mkstemp` temp file beside it and `rename()`s that over `status.dat` every status update (`xdata/xsddefault.c`, `my_rename` in `base/utils.c`). A file bind holds the inode it was given at container start, so the container kept reading the first copy. About 180 s after each start, the canary's `last_check` in that copy was older than `--max-check-age` and the probe failed every cycle. The delivery records were already mounted by directory, so their checks passed.

The same compose file already mounted the canary's command pipe by directory, for the same kind of reason (Nagios recreates the pipe on restart).

Reproduced with `unshare -rm`: after a rename over the source, a file bind showed the old contents and a directory bind showed the new file.

## What changed

| Repo | File | Change |
|---|---|---|
| claude-plugins | `probes/compose.yaml` | `alerting-probe` mounts `${SRE_NAGIOS_VAR_DIR:?}:/nagios/var:ro`; `SRE_NAGIOS_STATUS_FILE` and `SRE_NAGIOS_RECORD_DIR` are gone |
| claude-plugins | `probes/alerting_probe.py` | Reads `info { created= }` with the canary's `last_check` in one pass. `--max-status-age` (60 s): an older `status.dat` fails as `status: status.dat last written Ns ago (max 60s)` and skips the canary-age check; no `created=` fails as `status: no created= in status.dat` |
| claude-plugins | `tests/probes/test_alerting_probe.py`, `tests/probes/test_compose.py` | Status-age cases; no service may bind a file Nagios renames; the alerting mounts are pinned |
| claude-plugins | `.env.example`, `compose.site.example.yaml`, `probes/README.md`, `docs/deployment.md` | The directory mount and new paths |
| ansible | `vars/sre_probes.yml`, `templates/sre-probes/probes.env.j2`, `compose.site.yaml.j2`, `docs/ARCHITECTURE.md` | `sre_alerting_var_dir`, `sre_alerting_max_status_age`, the new paths; the plugin pin and image digest move to #110's merge |

## Decisions (grilled 2026-12-20)

1. Mount the whole Nagios var directory read-only, not a narrower directory made by moving `status.dat` in `nagios.cfg`. That would touch Nagios and every other reader of `status.dat` during the freeze. The probe can now read `retention.dat`, `objects.cache` and `nagios.log`. It still can't write the command pipe: the pipe's group is 1000, the probe runs as 950 with no `group_add`, and the mount is read-only.
2. Add the `status.dat` age check, even though it rebuilds the image, so a stale view reports itself rather than looking like a stalled scheduler.
3. Leave the error budget to recover by itself. The false failures roll out of the 7-day window, so the SLO stays exhausted until about 7 days after the deploy. Exceptions are owner decisions recorded per ADR 0015.

## Deviations from the plan

- Implemented on Opus, not the Sonnet-class model the STANDARD rating calls for: the session couldn't switch models.
- ADR 0033 is unchanged: it says the probe reads "through bind mounts" without naming a file mount.
- The ansible PR was opened as a draft before #110 merged, so the pin and digest are added to it afterwards.

## Deploy and verify (owner)

1. Merge claude-plugins#110; `sre-probes-image.yml` builds `sre-probes:0.43.2`.
2. Pin `sre_probes_plugin_version` and `sre_probes_image` in ansible#454, merge it.
3. `ansible-playbook -i inventory/hosts.ini sre-probes.yml --check --diff`, then the real run.
4. `probe_success{target="alerting"}` is 1 and still 1 more than 3 minutes after the container starts. `docker exec sre-probes-alerting-probe-1 grep -m1 created= /nagios/var/status.dat` tracks the host file. The probe's journal shows no `status:` or `canary:` failures.
