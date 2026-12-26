#!/bin/sh
# gh with the writer App's current token (homelabia#623, ADR 0038).
#
# Installed as /usr/local/bin/gh, ahead of the real binary (/usr/local/libexec/gh, not on PATH).
# The token minter replaces the token every 30 minutes; reading it here, on every call, means no
# process holds one that expires under it: the agent's gh, the gateway's own (run_gh, the tracker)
# and git, whose credential helper is `gh auth git-credential`. The token is never printed.
#
# With no token file (a site without the App) GH_TOKEN from the environment is used, if set.
#
# A --jq filter can read gh's environment (env, $ENV), and so the token. Some gh reads run without an
# approver, and a filter can write the token in a form no redaction knows, so a filter that names either is
# refused for every call (homelabia#734). jq has no other way to spell them. Any short cluster with a 'q' and
# the word after it are taken as a filter, which can only refuse too much.
set -eu

names_env() {
    case " $1 " in
        *[!A-Za-z0-9_]env[!A-Za-z0-9_]* | *[!A-Za-z0-9_]ENV[!A-Za-z0-9_]*) return 0 ;;
    esac
    return 1
}

filter_next=0
for arg in "$@"; do
    is_filter="${filter_next}"
    filter_next=0
    case "${arg}" in
        --jq) filter_next=1 ;;
        --jq=*) is_filter=1 ;;
        --*) ;;
        -*q*) is_filter=1 filter_next=1 ;;
    esac
    # -qenv: the name follows the option's own letter.
    if [ "${is_filter}" = 1 ] && { names_env "${arg}" || names_env "${arg#-*q}"; }; then
        echo "gh: a --jq filter may not read the environment (env, \$ENV)" >&2
        exit 5
    fi
done

token_file="${SRE_GITHUB_TOKEN_FILE:-/run/sre-github/token}"
if [ -s "${token_file}" ]; then
    GH_TOKEN="$(cat "${token_file}")"
    export GH_TOKEN
elif [ -z "${GH_TOKEN:-}" ]; then
    echo "gh: no GitHub token: ${token_file} is missing or empty (is the token minter running? see /sre status)" >&2
    exit 4
fi
exec /usr/local/libexec/gh "$@"
