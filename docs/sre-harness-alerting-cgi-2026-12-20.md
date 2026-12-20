# sre-harness 0.44.0: the alerting probe and canary reach Nagios through its CGIs

Date: 2026-12-20. Ticket: pgmac-net/homelabia#649 (from the homelabia#621 investigation). Decision record: `plugins/sre-harness/docs/adr/0035-the-alerting-probe-and-canary-reach-nagios-through-its-cgis.md`.

## What changed

- `probes/nagios_cgi.py` (new, standard library): basic-auth `statusjson.cgi` reads and `cmd.cgi` command 160. It reads the password from a file and refuses a URL carrying credentials. Plain `http://` goes only to loopback or a host listed in `--allow-http-host`. A `cmd.cgi` reply counts as sent only when it says "successfully submitted", because Nagios answers 200 when it refuses.
- `alerting_probe.py`: `--status-source file|http` (default `file`). The http source reads `last_data_update` (in place of `status.dat`'s `created=`) and the canary's `last_check` in one request, with the same limits and failure lines. The password file is read each cycle.
- `send_alerting_canary.py` (new): the `cmd.cgi` sender, with the same `-e`/`-d` loop and TERM handling as `send_alerting_canary.sh`, which stays until the cutover has soaked.
- `compose.yaml`:
  - the probe mounts only `<var>/sre-canary` read-only and gets secret `nagios-probe-password`;
  - the canary drops its pipe mount, `group_add` and `network_mode: none`, joins the `probes` network and gets secret `nagios-canary-password`;
  - `.env.example` drops `SRE_NAGIOS_RW_DIR` and `SRE_NAGIOS_CMD_GID` (and with them the 1001-vs-1000 mismatch).
- Tests: a fake Nagios CGI server (`tests/probes/conftest.py`) that behaves as Core 4.5.9 did in homelabia#621, plus tests for the client, the probe's http source and the sender.

## Why this shape

- The client is shared, against the one-file-per-probe convention, so the rules that protect a Nagios login exist once.
- The base compose file moves to the HTTP layout in this release. Ansible pins the plugin version and the image together, so rolling back means re-pinning 0.43.2. The file source stays in the code until the soak ends, usable through a site override.

## Site work (not in this repository)

- nagios-config: `sre-probe` in `authorized_for_read_only` (pgmac-net/nagios-config#76).
- ansible: htpasswd entries for `canary` and `sre-probe`, the two secret files, the flipped commands and the pins.
