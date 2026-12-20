#!/bin/sh
# Grafana MCP server for the gateway's agent (homelabia#238, #622): read-only, Prometheus query and
# datasource tools only. The service-account token is read from its compose secret at start and
# is never kept in an MCP config. GRAFANA_URL comes from the container's environment.
set -eu
token_file="${SRE_HARNESS_SECRETS_DIR:-/run/secrets}/grafana-mcp-token"
if [ -z "${GRAFANA_URL:-}" ]; then
    echo "grafana-mcp: GRAFANA_URL is not set" >&2
    exit 2
fi
GRAFANA_SERVICE_ACCOUNT_TOKEN="$(cat "${token_file}")"
export GRAFANA_SERVICE_ACCOUNT_TOKEN
exec mcp-grafana --disable-write --enabled-tools prometheus,datasource "$@"
