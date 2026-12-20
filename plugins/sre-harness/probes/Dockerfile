# syntax=docker/dockerfile:1
#
# sre-probes: the probe stack's one image (homelabia#504, ADR 0033). Each compose service picks
# its probe with `command:`; the probes are standard-library Python plus these binaries:
#   openssh-client  vm_write_probe.py (forced-command SSH to each guest)
#   openssl         security_probe.py (signs the GitHub App JWT)
#   nfs-common      nfs_probe.py (showmount, and setuid mount.nfs for the fresh mount)
# Alloy is not in this image: the stack runs the upstream grafana/alloy image beside it.
#
# Runs as the service identity (UID/GID 950 by default, overridable at build time so another
# environment can match its host user). No secret is ever copied in: compose mounts them at
# /run/secrets.

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ARG SRE_UID=950
ARG SRE_GID=950

# hadolint ignore=DL3008 - the base image is pinned by digest; Debian security updates are wanted
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client openssl nfs-common \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid "${SRE_GID}" sre-harness \
    && useradd --system --uid "${SRE_UID}" --gid "${SRE_GID}" --home-dir /home/sre-harness \
        --create-home --shell /usr/sbin/nologin sre-harness

COPY --chmod=0755 alerting_probe.py nfs_probe.py security_probe.py vm_write_probe.py healthcheck.py \
    nagios_cgi.py send_alerting_canary.py send_alerting_canary.sh /opt/sre-probes/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER sre-harness
WORKDIR /home/sre-harness

# Each service sets its own healthcheck (its port and path) and command.
ENTRYPOINT []
CMD ["python3", "/opt/sre-probes/healthcheck.py"]
