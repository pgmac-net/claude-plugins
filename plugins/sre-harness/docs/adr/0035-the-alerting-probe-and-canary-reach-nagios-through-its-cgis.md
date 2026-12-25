# The alerting probe and canary reach Nagios through its CGIs

ADR 0033 left Nagios reached through bind mounts: the alerting probe read `status.dat`, and the canary wrote one external command an hour to the command pipe by joining the pipe's group. On the first site that group is a person's primary group, and neither container could run anywhere the files cannot be mounted. homelabia#621 compared three remote interfaces on Nagios Core 4.5.9, with tests:

- **Livestatus** (the module already in the image, and the Expensify fork built from source) loads, but returns the wrong host and service tables. Its TCP port has no authentication and no command scoping: any client that reaches it can send any command.
- **A Naemon core swap** removes the classic CGIs that the gateway runner, the Nagios MCP server, the status page and the Android app read.
- **`statusjson.cgi` and `cmd.cgi`** are already served, behind Apache basic auth. `cmd.cgi` scopes commands by contact: a login that is the only contact of one service can send commands for that service and is refused for every other. `statusjson.cgi` returns what the probe reads.

**The probe reads `statusjson.cgi`; the canary posts to `cmd.cgi` (homelabia#649).** Each has its own CGI login and its own compose secret:

- `sre-probe` is listed in `authorized_for_read_only`, so it can never send a command. Read scoping is not a boundary in Nagios: a single-service `statusjson.cgi` query answers any authenticated login. The probe's login is therefore treated as able to read everything, and kept read-only.
- `canary` is named after the canary contact, the only contact of `alerting-canary`. That role alone lets `cmd.cgi` accept command 160 (`SEND_CUSTOM_SVC_NOTIFICATION`) for that service. The login has no `authorized_for_*` entry, and is not a contact of the host: host contacts can send commands for the host's services.

`statusjson.cgi`'s `last_data_update` follows `status.dat`'s `created=` (about one second behind, every status update interval), so the probe's staleness check keeps its meaning and its limit.

**A login goes over plain http only to a host the site names.** `nagios_cgi.py` refuses `http://` unless the host is loopback or listed in `--allow-http-host`, and refuses any URL that carries credentials. A site lists a host only when the traffic stays on the machine, as for a Nagios container on the probes' own host. Anywhere else needs https. The password comes from a file each request, never argv, the environment or a URL.

**The client is shared.** The probes are one file each by design, but the rules that protect a login must exist once, so `nagios_cgi.py` is imported by both `alerting_probe.py` and `send_alerting_canary.py`. (Since 0.54.6 the probes also share `probe_server.py`, their HTTP server and shutdown: one file each suited probes installed one by one as user services, and they now ship in one image, homelabia#717.)

## Consequences

- The canary has no mounts, no borrowed group and an ordinary network; the person's group leaves the deployment.
- The probe still mounts one directory read-only: the canary delivery records (`sre-canary/*.last`), written by the notify scripts. No Nagios interface exposes them, so a probe running away from Nagios still needs a path to them (open item from homelabia#621).
- `cmd.cgi` answers HTTP 200 whether or not it ran a command, so a send counts only when the reply says it was submitted.
- With `lock_author_names` Nagios records the notification's author as the canary contact's alias (`Alerting canary (sre-harness)` on the first site), not `sre-harness` or the login name. Nothing reads it. (Corrected after the cutover: this ADR first said the login name.)
- A site's htpasswd file must hold both logins. A missing or wrong one fails the probe loudly (`HTTP 401 (login refused)`) rather than passing.
- The file status source (`--status-source=file`, `status.dat`) and the pipe sender (`send_alerting_canary.sh`) stayed until the cutover had soaked 48 hours, then went in 0.50.0 (homelabia#649). `--status-source` went with them: statusjson.cgi is the only source, and `--nagios-url` is required.
