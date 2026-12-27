# Deploying the harness

How the harness's long-running parts run on a site's hosts, what each reaches and with which credential, and what a second environment has to provide. The decisions are ADR 0033 (homelabia#504) and ADR 0036 (the gateway, homelabia#622). This page names roles, never a site's hosts: each site keeps the mapping to its own hosts in its site repository.

## Components

| Component | What it is | Runs as (0.45.0) | Target |
|---|---|---|---|
| Probe stack | Alloy and the probes below, shipping `probe_*` series to the metrics backend | **containers** under the service identity (`probes/compose.yaml`) | done |
| Chat gateway | `gateway/`: chat, agent sessions, unattended triage, the runner | **a container** under the service identity (`gateway/container/compose.yaml`) | done; interim credentials until homelabia#623 to #625 |
| Budget check | `scripts/budget.py` under the monitoring agent (NRPE), as the monitoring user | the monitoring user, from a copy of a plugin checkout | copy from a pinned release, not a checkout (child issue) |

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

### The chat gateway

Two compose services from the `sre-gateway` image: `gateway` (ADR 0036) and `token-minter`, the only holder of the writer App's key, running as its own user (ADR 0038). Bridge network, no published port, read-only apart from its home and two tmpfs mounts (`/tmp`, and the uv cache root the entrypoint rebuilds at each start; the scripts' environments stay on the image's read-only layer). Names only below: no value appears here or in any issue.

| Reaches | How it authenticates (0.45.0) | Secret file | Target identity |
|---|---|---|---|
| Chat (Socket Mode) | The app's bot and app tokens | `slack-bot-token`, `slack-app-token` | Unchanged: they are the app's own tokens |
| The model | `claude-code`: a subscription token; `opencode-go`: an API key. Only the selected agent's is read, and the backup agent's when `SRE_GATEWAY_BACKUP` is set (ADR 0043) | `claude-oauth-token`, `opencode-api-key` | An API key meant for an unattended service, or a cloud provider's IAM role (homelabia#625) |
| Issue host (`gh`, and `git` through gh's credential helper): tracker records, comments, audit and review PRs | The writer App's installation token (0.47.0, ADR 0038): Contents, Issues and Pull requests RW, Metadata R, on `SRE_GITHUB_REPOSITORIES` only. `token-minter` mints it every 30 min into a tmpfs the gateway mounts read-only (`/run/sre-github/token`); a `gh` shim reads it on every call. Commits go through the API (`audit.py commit`, `gh_commit.py`), so GitHub signs them; every branch requires signed commits and the default branch a reviewed pull request, so the App cannot merge. `/sre status` shows the token's identity and age | `github-app-key`, in the minter's own secrets directory (`SRE_MINTER_SECRETS_DIR`, owned by `SRE_MINTER_UID`); the App and installation IDs in `.env` | Done: the long-lived `github-token` is gone |
| The cluster (`kubectl`, read-only triage) | A ServiceAccount's long-lived token, through a kubeconfig with no secret in it (`KUBECONFIG=/etc/sre-gateway/kubeconfig`, whose user's `tokenFile` is the secret). The account's ClusterRole only reads: `get`/`list`/`watch` on the resources triage reads and `pods/log`; never secrets, configmaps, exec, attach, port-forward, proxies, token minting, RBAC or writes (ADR 0037). `/sre status` says whether the cluster answers and as whom; the gateway starts without it | `kube-token`, and the kubeconfig (configuration, in the config directory) | Unchanged. Tier 2 remediation, when enabled, gets a separate account and role |
| Monitoring alerts (the runner) | Nagios CGI basic auth over plain http to the host's own name, listed in `runner.allow_http_hosts`; no redirects, no proxies | `runner-nagios-user`, `runner-nagios-pass` | Unchanged while it runs beside Nagios; remotely, the same CGIs over https (ADR 0035) |
| Monitoring MCP servers | The Nagios MCP over HTTPS (no local `nagios-mcp`); Grafana MCP launched in the container with its token | `grafana-mcp-token` | Unchanged |
| Metrics reads (`slo.py`, charts) | A metrics:read token, read from `SRE_HARNESS_SECRETS_DIR` | `grafana-read-token` (the site's `slo.token_file`) | Unchanged |
| Monitoring graphs | The graph proxy's signing key | `nagiosgraph-key` (the site's `key_file`) | Unchanged |
| Site and context repositories | Clones in the gateway home, cloned and fast-forwarded by the deployment; the site's is writable (audit worktrees) | none | Unchanged |
| Hosts over SSH | The host access identity (ADR 0046): the gateway's own user on each host, with its own key. The hosts, their users and their pinned host keys are read-only mounts (`ssh_config`, `ssh_known_hosts` in the config directory), so an unlisted host or a changed host key is refused. A command over ssh always asks (ADR 0042) | `ssh-key` | A key each host limits to a fixed set of commands |
| Ansible | Nothing: the gateway runs no plays | none | Steps left to a person |

Every secret file is mounted, so a site that does not use one (the other agent's key, a runner login) writes it empty. The secrets directory is on the chat policy's deny list, and the gateway scrubs the values of its files from everything it posts.

## The service identity

A system user and group, `sre-harness`, UID and GID 950 by default (the image's build arguments `SRE_UID`/`SRE_GID` change it). No login shell and no home under `/home`. It owns:

| Path (default) | Mode | Holds |
|---|---|---|
| `/etc/sre-harness/probes` | 0750 | `config.alloy`, `nfs-fstab`, `vm-known-hosts` |
| `/etc/sre-harness/secrets` | 0700 | one file per secret, each 0400 |
| `/var/lib/sre-harness/probes` | 0750 | `alloy/` (Alloy's WAL), `security/security-seen.json` |
| `/opt/sre-harness/probes` | 0755 | `compose.yaml`, `compose.site.yaml`, `.env` |
| `/etc/sre-harness/gateway` | 0750 | `mcp.json` (the agent's MCP servers, no tokens), `kubeconfig`, `ssh_config`, `ssh_known_hosts` (empty when unused; root owns `ssh_config`, 0640, or ssh refuses it) |
| `/etc/sre-harness/secrets/gateway` | 0700 | the gateway's secret files, each 0400 |
| `/var/lib/sre-harness/gateway` | 0700 | the gateway home: `pgmac/<repo>` checkouts, `.local/state/sre-harness`, `.claude`, `incident-evidence` |
| `/opt/sre-harness/gateway` | 0755 | `compose.yaml`, `compose.site.yaml`, `.env` |

## The secrets contract

Whatever stores them, a site delivers these files to `SRE_SECRETS_DIR` (the probes) and `SRE_GATEWAY_SECRETS_DIR` (the gateway, listed in the gateway's table above), owned by the service identity, mode 0400. Compose mounts each at `/run/secrets/<name>`.

| File | What it is | Scope | Rotation |
|---|---|---|---|
| `grafana-remote-write-token` | Metrics backend access-policy token | metrics write only | Replace the file, `docker compose restart alloy` |
| `vm-probe-key` | Private SSH key (ed25519) of the probe-only guest user | Forced command on each guest; no shell | New key pair; install the public half on the guests first |
| `dtrack-key` | Dependency tracker API key of a read-only team | view portfolio, view vulnerabilities | Replace the file, restart `security-probe` |
| `github-app-key` | Private key (PEM) of the read-only GitHub App | Issues read, Metadata read, on the owner's repositories | Generate a new key in the App, replace the file, then revoke the old key |
| `ssh-key` | Private SSH key (ed25519) of the gateway's host access identity | Whatever its user may do on each host, which may be root through `sudo`. Restrict each `authorized_keys` line with `restrict` and `from=` | Delete the file, let the deployment make a new pair, then replace the public half on every host |

## Deploying to a second environment

1. Create the service identity and the directories above.
2. Write the secret files.
3. Write `config.alloy` (scrape `<service>:<port>` on the compose network, read the token with `local.file` from `/run/secrets/grafana-remote-write-token`), `nfs-fstab` and `vm-known-hosts`.
4. Copy `probes/compose.yaml`; write `.env` from `probes/.env.example` and `compose.site.yaml` from `probes/compose.site.example.yaml`.
5. `docker compose -f compose.yaml -f compose.site.yaml up -d`, then check every target reports within five minutes.

Keep the `job`, `target` and `instance` labels the SLO selectors read.

### The gateway

1. Create the service identity and the gateway's directories above.
2. Write the gateway's secret files (empty for any it does not use) and `mcp.json` (from `gateway/container/mcp.example.json`).
3. Clone the site repository and any context repositories into `<gateway home>/<dir>/<repo>`, matching the paths `site.yaml` names under `~`, owned by the service identity.
4. In the site: list the Nagios host in `runner.allow_http_hosts` if the runner reaches it over plain http on the same host.
5. Copy `gateway/container/compose.yaml`; write `.env` from `gateway/container/.env.example`, and a `compose.site.yaml` with any read-only mounts.
6. `docker compose -f compose.yaml -f compose.site.yaml up -d`, then wait for the service to be healthy (connected to chat).

## Building the images

`.github/workflows/sre-probes-image.yml` builds `probes/` on a merge to main that touches it, and pushes `<registry>/sre-probes:<sre-harness version>` and `sha-<short>`. It runs on the repository's self-hosted runner, so it never runs for pull requests: this repository is public, and a fork's pull request runs the fork's copy of the workflow, which no guard in the file can stop. Pull requests are checked by the plugin's tests on GitHub's runners. It runs only on main, and only when two repository variables are set: `SRE_PROBES_REGISTRY` (registry host and port) and `BUILDKIT_ENDPOINT` (the remote BuildKit's `tcp://` address). Sites pin the pushed image by digest.

`.github/workflows/sre-gateway-image.yml` does the same for the gateway: on a merge to main that touches anything the gateway runs (the gateway, scripts, skills, hooks, schemas, templates, adapters or `plugin.json`), it builds `gateway/container/Dockerfile` with the plugin as its context and pushes `<registry>/sre-gateway:<sre-harness version>` and `sha-<short>` to the same registry, under the same conditions.
