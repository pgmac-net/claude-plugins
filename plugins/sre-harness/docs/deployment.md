# Deploying the harness

How the harness's long-running parts run on a site's hosts, what each reaches and with which credential, and what a second environment has to provide. The decision is ADR 0033 (homelabia#504). This page names roles, never a site's hosts: each site keeps the mapping to its own hosts in its site repository.

## Components

| Component | What it is | Runs as (0.41.0) | Target |
|---|---|---|---|
| Probe stack | Alloy and the probes below, shipping `probe_*` series to the metrics backend | **containers** under the service identity (`probes/compose.yaml`) | done |
| Chat gateway | `gateway/`: chat, agent sessions, unattended triage, the runner | a person's user service | container, child issue of homelabia#504 |
| Budget check | `scripts/budget.py` under the monitoring agent (NRPE), as the monitoring user | the monitoring user, from a copy of the gateway's checkout | copy from a pinned release, not the gateway's checkout (child issue) |

### The probe stack

| Service | Reaches | How it authenticates | Secret / config file |
|---|---|---|---|
| `alloy` | Each probe on the compose network; blackbox targets (HTTPS, DNS, TLS); the metrics backend's remote-write endpoint | Basic auth, a write-only access-policy token | secret `grafana-remote-write-token`; config `config.alloy` |
| `nfs-probe` | The NFS server (TCP 2049 and 111, `showmount`); a fresh mount of the export; the host's long-lived mount of it | NFS `sec=sys`: writes as the service identity's UID | config `nfs-fstab` (one `user,noauto` line) |
| `vm-write-probe` | Each guest over SSH, as a probe-only user whose key is forced to run one write-and-read-back command | A probe-only SSH key; pinned host keys | secret `vm-probe-key`; config `vm-known-hosts` |
| `security-probe` | The dependency tracker's API; the issue host's API | A read-only API key (view portfolio and vulnerabilities); a read-only GitHub App (Issues read, Metadata read), whose installation tokens it mints itself | secrets `dtrack-key`, `github-app-key` |
| `alerting-probe` | Nagios' `statusjson.cgi`; the canary delivery records | CGI basic auth as a read-only login (`sre-probe`, in `authorized_for_read_only`); a read-only bind mount of the records' directory (`<var>/sre-canary`), never of a file (homelabia#647) | secret `nagios-probe-password` |
| `alerting-canary` | Nagios' `cmd.cgi`, command 160 for `alerting-canary` only | CGI basic auth as `canary`, the canary contact's own login: being the service's only contact is what lets `cmd.cgi` accept it (ADR 0035) | secret `nagios-canary-password` |

Both logins live in the Nagios htpasswd file, which the site provisions. Plain http carries them only to a host listed in `--allow-http-host`, which a site sets only when Nagios runs on the probes' own host; anywhere else needs https.

### The chat gateway (moves later)

What it reaches today, so its child issues start from the full list. Names only: no value appears here or in any issue.

| Reaches | Today | Target identity |
|---|---|---|
| Chat (Socket Mode) | Bot and app tokens (`SLACK_BOT_TOKEN`, `SLACK_APP_TOKEN`) | Unchanged: they are the app's own tokens |
| The model | `CLAUDE_CODE_OAUTH_TOKEN`, a subscription token | An API key meant for an unattended service, or a cloud provider's IAM role (child issue) |
| Issue host (`gh`): tracker records, comments, PRs, signed commits | A person's `gh` login | A GitHub App for writes, scoped per repository; commits signed through the API or a machine user (child issue) |
| The cluster (`kubectl`, read-only triage) | A person's admin kubeconfig | A ServiceAccount with read-only RBAC, kubeconfig from its token (child issue) |
| Monitoring alerts (the runner) | Nagios CGI basic auth on the host's loopback (`SRE_RUNNER_NAGIOS_USER`, `SRE_RUNNER_NAGIOS_PASS`) | Unchanged while it runs beside Nagios; remotely, the same CGIs over https (ADR 0035) |
| Monitoring MCP servers | `grafana-mcp-token` (Grafana MCP), the Nagios MCP over HTTPS | Unchanged; files under the service identity |
| Metrics reads (`slo.py`, charts) | `grafana-read-token` | Unchanged; a file under the service identity |
| Monitoring graphs | `nagiosgraph-key` (signs proxy URLs) | Unchanged; a file under the service identity |
| Site and runbook repositories | Clones in a person's home, refreshed by the deployment | Cloned or mounted read-only into the container (child issue) |
| Hosts over SSH, Ansible | A person's SSH keys, only if a runbook step is approved | Per-purpose keys, or steps left to a person (child issue) |

## The service identity

A system user and group, `sre-harness`, UID and GID 950 by default (the image's build arguments `SRE_UID`/`SRE_GID` change it). No login shell and no home under `/home`. It owns:

| Path (default) | Mode | Holds |
|---|---|---|
| `/etc/sre-harness/probes` | 0750 | `config.alloy`, `nfs-fstab`, `vm-known-hosts` |
| `/etc/sre-harness/secrets` | 0700 | one file per secret, each 0400 |
| `/var/lib/sre-harness/probes` | 0750 | `alloy/` (Alloy's WAL), `security/security-seen.json` |
| `/opt/sre-harness/probes` | 0755 | `compose.yaml`, `compose.site.yaml`, `.env` |

## The secrets contract

Whatever stores them, a site delivers these files to `SRE_SECRETS_DIR`, owned by the service identity, mode 0400. Compose mounts each at `/run/secrets/<name>`.

| File | What it is | Scope | Rotation |
|---|---|---|---|
| `grafana-remote-write-token` | Metrics backend access-policy token | metrics write only | Replace the file, `docker compose restart alloy` |
| `vm-probe-key` | Private SSH key (ed25519) of the probe-only guest user | Forced command on each guest; no shell | New key pair; install the public half on the guests first |
| `dtrack-key` | Dependency tracker API key of a read-only team | view portfolio, view vulnerabilities | Replace the file, restart `security-probe` |
| `github-app-key` | Private key (PEM) of the read-only GitHub App | Issues read, Metadata read, on the owner's repositories | Generate a new key in the App, replace the file, then revoke the old key |

## Deploying to a second environment

1. Create the service identity and the directories above.
2. Write the secret files.
3. Write `config.alloy` (scrape `<service>:<port>` on the compose network, read the token with `local.file` from `/run/secrets/grafana-remote-write-token`), `nfs-fstab` and `vm-known-hosts`.
4. Copy `probes/compose.yaml`; write `.env` from `probes/.env.example` and `compose.site.yaml` from `probes/compose.site.example.yaml`.
5. `docker compose -f compose.yaml -f compose.site.yaml up -d`, then check every target reports within five minutes.

Keep the `job`, `target` and `instance` labels the SLO selectors read.

## Building the image

`.github/workflows/sre-probes-image.yml` builds `probes/` on a merge to main that touches it, and pushes `<registry>/sre-probes:<sre-harness version>` and `sha-<short>`. It runs on the repository's self-hosted runner, so it never runs for pull requests: this repository is public, and a fork's pull request runs the fork's copy of the workflow, which no guard in the file can stop. Pull requests are checked by the plugin's tests on GitHub's runners. It runs only on main, and only when two repository variables are set: `SRE_PROBES_REGISTRY` (registry host and port) and `BUILDKIT_ENDPOINT` (the remote BuildKit's `tcp://` address). Sites pin the pushed image by digest.
