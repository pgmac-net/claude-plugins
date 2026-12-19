# Probes

The synthetic probes behind the harness's journeys, and the image and compose file that run them as the probe stack (ADR 0033, homelabia#504). Deployment, credentials and the secrets contract: `../docs/deployment.md`.

| File | Probe | Serves | SLO target |
|---|---|---|---|
| `nfs_probe.py` | NFS server reachable, export listed, fresh mount writes and reads back, held mount still writes | `/metrics` | `nfs-write` |
| `vm_write_probe.py` | Each guest writes, fsyncs and reads back 4 KiB over a forced-command SSH key | `/probe?target=<guest>` | `vm-write-<guest>` |
| `security_probe.py` | Dependency tracker coverage, feeds, detection, triage | `/probe?target=<check>` | `security-<check>` |
| `alerting_probe.py` | Nagios' status file is current, and the canary notification was checked and delivered on every channel | `/metrics` | `alerting` |
| `send_alerting_canary.sh` | Sends the canary notification through the Nagios command pipe (`-e 3600` in the container) | — | — |
| `healthcheck.py` | Container liveness: the probe's server answers at all | — | — |

Each probe is one standard-library Python file with no shared module, so it can also run on its own (`python3 nfs_probe.py --help`). Every listener defaults to `127.0.0.1`; the compose services pass `--listen=0.0.0.0`.

Tests: `uv run --no-project --with pytest pytest tests/probes` from the plugin root.
