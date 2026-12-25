# Probes

The synthetic probes behind the harness's journeys, and the image and compose file that run them as the probe stack (ADR 0033, homelabia#504). Deployment, credentials and the secrets contract: `../docs/deployment.md`.

| File | Probe | Serves | SLO target |
|---|---|---|---|
| `nfs_probe.py` | NFS server reachable, export listed, fresh mount writes and reads back, held mount still writes | `/metrics` | `nfs-write` |
| `vm_write_probe.py` | Each guest writes, fsyncs and reads back 4 KiB over a forced-command SSH key | `/probe?target=<guest>` | `vm-write-<guest>` |
| `security_probe.py` | Dependency tracker coverage, feeds, detection, triage | `/probe?target=<check>` | `security-<check>` |
| `alerting_probe.py` | Nagios' status is current, and the canary notification was checked and delivered on every channel. Status from `statusjson.cgi` as a read-only CGI login (ADR 0035) | `/metrics` | `alerting` |
| `send_alerting_canary.py` | Sends the canary notification through `cmd.cgi` as the canary contact's CGI login (`-e 3600` in the container) | — | — |
| `nagios_cgi.py` | Not a probe: the Nagios CGI client both alerting files share (basic auth from a password file; plain http only to loopback or an `--allow-http-host`) | — | — |
| `probe_server.py` | Not a probe: the HTTP answers, start and stop, and command-line options the probes share | — | — |
| `healthcheck.py` | Container liveness: the probe's server answers at all | — | — |

What a probe checks is in its own standard-library Python file. The shared modules sit beside it, so a probe can still be run by hand from this directory (`python3 nfs_probe.py --help`), but not copied elsewhere on its own. `nagios_cgi.py` keeps the rules that protect a Nagios login in one place (ADR 0035). Every listener defaults to `127.0.0.1`; the compose services pass `--listen=0.0.0.0`.

Tests: `uv run --no-project --with pytest pytest tests/probes` from the plugin root.
