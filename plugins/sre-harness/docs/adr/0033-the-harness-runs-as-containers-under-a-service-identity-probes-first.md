# The harness runs as containers under a service identity, probes first

Until 0.41.0 every runtime component (the chat gateway, Alloy and the probes) ran as a person's user services, with lingering, from code, config and secrets in that person's home. On 2026-12-09 the prober host rebooted. Its home directory is encrypted and unlocks only at an interactive login, so nothing started. The probes were missing for 32 minutes. The SLOs count a missing probe as a failure, so every SLO measured from that host lost about 37 of its 50-minute weekly budget (homelabia#504).

**The harness is deployed as containers under a dedicated service identity.** A system user and group (`sre-harness`, UID/GID 950 by default) own every host file, and the containers run as that UID. Nothing lives under a person's home, and nothing needs a login. Docker's `restart: unless-stopped` and the Docker service's own start at boot replace lingering. A second environment runs the same images with its own settings. The images are built by the plugin's CI and pinned by digest by the site.

**The probe stack moves first, the gateway later.** The probes hold the SLO budget, and their credentials are already per-purpose. The gateway's credentials need more work: an issue-writing GitHub identity, a cluster ServiceAccount and an unattended Claude credential. They are child issues of homelabia#504. The pattern (image, compose, secrets contract, service identity) is proven on the probes before the gateway follows it.

**The probe code is the plugin's; the deployment is the site's.** The probes moved from the site's infrastructure repository into `probes/`, with their tests. Hostnames, guest lists, Nagios paths and the Alloy configuration are site data. The guest-side script the VM probe runs over SSH is provisioning: the site installs it on each guest. The plugin ships:

- one `sre-probes` image, with one compose service per probe chosen by `command:`. It is standard-library Python plus `openssh-client`, `openssl` and `nfs-common`.
- `compose.yaml`, the site-independent structure: identity, capabilities, mounts, secrets, health checks and network.
- examples of the two files a site writes: `.env` (images, identity, host paths) and `compose.site.yaml` (each probe's command).

Alloy is the upstream image, pinned by digest, with the site's `config.alloy` mounted in.

**Secrets are files, never images or environment.** Each secret is a file the service identity owns (mode 0400) in one directory. Compose mounts them at `/run/secrets/<name>`. Alloy's remote-write token, an environment variable before, is now read with `local.file`. The file names are the contract a second environment fulfils, whatever its secret store. They are listed in `docs/deployment.md`.

**The NFS probe is the one privileged container.** Its fresh-mount step must mount the export the way the kernel's client does, or it measures something else. A userspace NFS client was rejected for that reason. The container gets `CAP_SYS_ADMIN` in its bounding set and runs with AppArmor's mount rule lifted. setuid stays allowed, so `no-new-privileges` is off for this service. The probe itself still runs as the service identity: a container-local fstab carries a `user,noauto` line, and setuid `mount.nfs` mounts it, as the host's fstab did before. The probe's file I/O is therefore never root's. The fresh mount stays in the container's mount namespace, and it adds `nolock`, because no `rpc.statd` runs in the container and the probe takes no locks. The held-handle step uses the host's own long-lived mount, bound `rslave`, so a mount that appears after boot, or after a recovery, reaches the probe.

**Nagios is reached through bind mounts, for now.** The alerting probe reads the status file and the canary records read-only. The canary mounts the directory of the command pipe, not the pipe itself, because Nagios recreates the pipe when it restarts. It joins the pipe's group with `group_add`. On the first site that group is a person's primary group. Inside the container it reaches only what is mounted: the pipe, and the query-handler socket beside it. A remote, authenticated interface to Nagios (a livestatus-style socket), for when the harness runs where these files cannot be mounted, is homelabia#621. *Superseded by ADR 0035: the probe and canary now reach Nagios through its CGIs.*

**The probes share one bridge network; nothing listens on the host.** Each probe gained `--listen` (default `127.0.0.1`, so a probe run by hand is unchanged), and listens on all interfaces inside its container. Alloy scrapes them by service name. The only published port is Alloy's UI, on the host's loopback. Outbound traffic is masqueraded through the host, so targets see the same source address and route as before. The canary has no network.

**Health checks test liveness, never results.** A check passes if the probe's HTTP server answers at all. A probe reporting a failure is producing SLO data, and restarting it would hide the failure.

**Labels do not change.** `job="sre-probe"`, `target` and `instance` are what the SLO selectors read. The move changes where the probes run, not what they report.

We rejected:

- one image per probe: four builds, SBOMs and update streams for one base image.
- host networking: every probe's metrics port would bind the host's interfaces.
- keeping the NFS probe as a host service: one exception would leave the identity work unfinished.
- running Alloy and the probes on the cluster they measure.

## Consequences

- An unattended reboot brings the probes back without a login; the cutover is proved by a reboot test with nobody logging in.
- The cutover costs at most one scrape interval of missing data per probe target. The old and new stacks never run together, because two Alloys writing the same series would conflict.
- The canary's container can write to the Nagios command pipe and talk to the query-handler socket, as the person whose group it borrows could; homelabia#621 is how that ends. (Ended by ADR 0035.)
- Building the image needs the site's BuildKit and registry, so the image workflow runs only on this repository's self-hosted runner, only for branches of this repository, and only when the site's variables are set.
- The gateway still depends on a person's login until its child issue moves it. *Moved by ADR 0036 (homelabia#622).*
