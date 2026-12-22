# sre-harness 0.50.0: the alerting probe reads Nagios only through its CGIs

Date: 2026-12-22. Ticket: pgmac-net/homelabia#649, step 6 (removal). Decision record: `plugins/sre-harness/docs/adr/0035-the-alerting-probe-and-canary-reach-nagios-through-its-cgis.md`.

The probe and canary moved to `statusjson.cgi` and `cmd.cgi` in 0.44.1 (live on macro from 2026-12-20 19:33 AEST). The 48-hour soak ended 2026-12-22 19:33 AEST. Over it the canary posted to #sre-canary every hour, with no missed hour, and no alerting-probe alert reached Slack.

## What changed

- `alerting_probe.py`: the `status.dat` source is gone, and `--status-source` and `--status-file` with it. `statusjson.cgi` is the only source, so `--nagios-url` is now required. Failure lines are unchanged for the http source.
- `send_alerting_canary.sh` (the command-pipe sender) is removed from the repository and the image.
- `compose.site.example.yaml` drops `--status-source=http`; the probes README and the sender's docstring say what replaced the old files.
- ADR 0035: the notification author is the canary contact's alias, not the login name (found on macro during the cutover). Its last consequence records the removal.
- Tests: the probe tests all run against the fake Nagios CGI server; the file-source and pipe-sender tests are gone, and the old flags are tested as refused.

## Site work (not in this repository)

ansible, in one change that pins this release's merge commit and image:

- the site compose drops `--status-source=http` (0.50.0 refuses it);
- `probes.env` drops `SRE_NAGIOS_RW_DIR` and `SRE_NAGIOS_CMD_GID`;
- `vars/sre_probes.yml` drops `sre_alerting_command_dir`, `sre_alerting_command_gid` and the 0.43.2 rollback notes.

Rollback after that change is re-pinning 0.44.1 with `--status-source=http` back in the site compose; 0.43.2 is no longer a rollback.
