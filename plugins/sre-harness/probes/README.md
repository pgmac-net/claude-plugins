# Probes

The synthetic probes behind the harness's journeys, and the image and compose file that run them as the probe stack (ADR 0033, homelabia#504). Deployment, credentials and the secrets contract: `../docs/deployment.md`.

| File | Probe | Serves | SLO target |
|---|---|---|---|
| `nfs_probe.py` | NFS server reachable, export listed, fresh mount writes and reads back, held mount still writes | `/metrics` | `nfs-write` |
| `vm_write_probe.py` | Each guest writes, fsyncs and reads back 4 KiB over a forced-command SSH key | `/probe?target=<guest>` | `vm-write-<guest>` |
| `security_probe.py` | Dependency tracker coverage, feeds, detection, triage | `/probe?target=<check>` | `security-<check>` |
| `alerting_probe.py` | Nagios' status is current, and the canary notification was checked and delivered on every channel. Status from `statusjson.cgi` (`--status-source=http`, ADR 0035) or `status.dat` (`file`, until the homelabia#649 cutover is finished) | `/metrics` | `alerting` |
| `send_alerting_canary.py` | Sends the canary notification through `cmd.cgi` as the canary contact's CGI login (`-e 3600` in the container) | — | — |
| `send_alerting_canary.sh` | The same through the Nagios command pipe; removed once the homelabia#649 cutover has soaked | — | — |
| `nagios_cgi.py` | Not a probe: the Nagios CGI client both alerting files share (basic auth from a password file; plain http only to loopback or an `--allow-http-host`) | — | — |
| `healthcheck.py` | Container liveness: the probe's server answers at all | — | — |

Each probe is one standard-library Python file, so it can also run on its own (`python3 nfs_probe.py --help`). The one shared module is `nagios_cgi.py`, so the rules that protect a Nagios login exist once (ADR 0035). Every listener defaults to `127.0.0.1`; the compose services pass `--listen=0.0.0.0`.

Tests: `uv run --no-project --with pytest pytest tests/probes` from the plugin root.
