# syntax=docker/dockerfile:1.7
#
# sre-gateway: the chat gateway as a container under the sre-harness service identity
# (homelabia#622, ADR 0036). Build context: plugins/sre-harness (the whole plugin is baked in,
# so the image digest is the plugin pin). Container/Dockerfile.dockerignore says what is sent.
#
# In the image:
#   the gateway (uv-locked venv)   /opt/sre-harness/venv
#   the plugin                     /opt/sre-harness/plugin
#   git, openssh-client            audit commits and pushes (gh is the credential helper); ssh to the
#                                  hosts the site lists, each command approved (ADR 0046)
#   gh, kubectl                    pinned release binaries, checked against their SHA-256
#   uv                             the agent runs every harness script with `uv run`
#   mcp-grafana                    read-only Grafana MCP, started by the grafana-mcp launcher
#   script environments            every PEP 723 script synced at build (see below)
# Not in the image: Pi (refused at --check), nagios-mcp (the agent uses the HTTPS server), any
# secret (compose mounts them at /run/secrets), the kubeconfig (compose mounts it read-only, ADR 0037).

ARG PYTHON_IMAGE=python:3.12-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.8@sha256:5cc1805e2426484abca4ad46ea783bab281fdb225fd82d8ce6d66a81254bac85

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE}

ARG SRE_UID=950
ARG SRE_GID=950
ARG KUBECTL_VERSION=v1.35.12
ARG KUBECTL_SHA256=8f92535a14b567adbda5b48f8192105ad42f53027d9b5f9edb869451809917e6
ARG GH_VERSION=2.104.0
ARG GH_SHA256=98cb101ad87dbbd3f6b2f2bfcbd43197ccd07643140121d8a9cfaa91eadbc24e
ARG MCP_GRAFANA_VERSION=2.2.0
ARG MCP_GRAFANA_SHA256=f93bfbd94cde68cc2e43cf5ba55da4f8e28b1a36b14fb14dadd566fc36b1312b

# hadolint ignore=DL3008 - the base image is pinned by digest; Debian security updates are wanted
RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssh-client ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid "${SRE_GID}" sre-harness \
    && useradd --system --uid "${SRE_UID}" --gid "${SRE_GID}" --home-dir /var/lib/sre-harness/gateway \
        --no-create-home --shell /usr/sbin/nologin sre-harness

COPY --from=uv /uv /usr/local/bin/uv

ADD --checksum=sha256:${KUBECTL_SHA256} --chmod=0755 \
    https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl /usr/local/bin/kubectl
ADD --checksum=sha256:${GH_SHA256} \
    https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_amd64.tar.gz /tmp/gh.tar.gz
RUN tar -xzf /tmp/gh.tar.gz -C /tmp \
    && install -D -m 0755 "/tmp/gh_${GH_VERSION}_linux_amd64/bin/gh" /usr/local/libexec/gh \
    && rm -rf /tmp/gh.tar.gz "/tmp/gh_${GH_VERSION}_linux_amd64"
ADD --checksum=sha256:${MCP_GRAFANA_SHA256} \
    https://github.com/grafana/mcp-grafana/releases/download/v${MCP_GRAFANA_VERSION}/mcp-grafana_Linux_x86_64.tar.gz \
    /tmp/mcp-grafana.tar.gz
RUN mkdir /tmp/mcp-grafana && tar -xzf /tmp/mcp-grafana.tar.gz -C /tmp/mcp-grafana \
    && install -m 0755 /tmp/mcp-grafana/mcp-grafana /usr/local/bin/mcp-grafana \
    && rm -rf /tmp/mcp-grafana.tar.gz /tmp/mcp-grafana

# uv uses the image's Python and never downloads one.
ENV UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3 \
    UV_LINK_MODE=copy \
    UV_NO_PROGRESS=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY . /opt/sre-harness/plugin

# The gateway, from its lock file, outside the plugin tree.
RUN cd /opt/sre-harness/plugin/gateway \
    && UV_PROJECT_ENVIRONMENT=/opt/sre-harness/venv UV_CACHE_DIR=/tmp/uv-build \
        uv sync --frozen --no-dev --no-editable \
    && rm -rf /tmp/uv-build

# Every harness script is a PEP 723 script the agent runs with `uv run`. Their environments are
# synced here, so a session needs no package index (and a fresh boot no network) for them.
# uv locks its cache, so the cache root must be writable; but the agent must not be able to
# change code that allow-listed commands run. So the environments and the archive they link to
# stay on this read-only layer, in uv-seed/, owned by root. At each start the entrypoint builds
# the cache root on a tmpfs (/opt/sre-harness/uv-cache, the path the environments were built
# at) from the small metadata directories, and links the two large ones back here.
ENV UV_CACHE_DIR=/opt/sre-harness/uv-cache
RUN for script in /opt/sre-harness/plugin/scripts/*.py; do \
        if grep -q '^# /// script' "${script}"; then uv sync --quiet --script "${script}" || exit 1; fi; \
    done \
    && mv /opt/sre-harness/uv-cache /opt/sre-harness/uv-seed \
    && mkdir /opt/sre-harness/uv-cache

COPY --chmod=0755 gateway/container/entrypoint.sh /usr/local/bin/sre-gateway-entrypoint
COPY --chmod=0755 gateway/container/grafana-mcp.sh /usr/local/bin/grafana-mcp
# gh reads the writer App's current token on every call (homelabia#623, ADR 0038).
COPY --chmod=0755 gateway/container/gh-shim.sh /usr/local/bin/gh

ENV PATH=/opt/sre-harness/venv/bin:${PATH} \
    HOME=/var/lib/sre-harness/gateway \
    SRE_HARNESS_PLUGIN=/opt/sre-harness/plugin \
    SRE_HARNESS_SECRETS_DIR=/run/secrets \
    SRE_GATEWAY_CONTAINER=1

USER sre-harness
WORKDIR /var/lib/sre-harness/gateway

ENTRYPOINT ["/usr/local/bin/sre-gateway-entrypoint"]
CMD []
