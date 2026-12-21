#!/bin/sh
# gh with the writer App's current token (homelabia#623, ADR 0038).
#
# Installed as /usr/local/bin/gh, ahead of the real binary (/usr/local/libexec/gh, not on PATH).
# The token minter replaces the token every 30 minutes; reading it here, on every call, means no
# process holds one that expires under it: the agent's gh, the gateway's own (run_gh, the tracker)
# and git, whose credential helper is `gh auth git-credential`. The token is never printed.
#
# With no token file (a site without the App) GH_TOKEN from the environment is used, if set.
set -eu

token_file="${SRE_GITHUB_TOKEN_FILE:-/run/sre-github/token}"
if [ -s "${token_file}" ]; then
    GH_TOKEN="$(cat "${token_file}")"
    export GH_TOKEN
elif [ -z "${GH_TOKEN:-}" ]; then
    echo "gh: no GitHub token: ${token_file} is missing or empty (is the token minter running? see /sre status)" >&2
    exit 4
fi
exec /usr/local/libexec/gh "$@"
