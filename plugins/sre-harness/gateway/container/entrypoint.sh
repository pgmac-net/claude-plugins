#!/bin/sh
# sre-gateway container entrypoint (homelabia#622, ADR 0036).
#
# 1. Read the secrets compose mounts in /run/secrets into the environment variables the gateway
#    already reads. The gateway takes the Slack tokens, the runner login and the OpenCode key out
#    of its environment before any agent starts; the Claude token stays, because the agent's own
#    Claude Code uses it. As a backup agent's (SRE_GATEWAY_BACKUP), it is taken out too, and given
#    only to that agent. Only the selected agents' model keys are read. There is no GitHub token
#    here: gh (a shim) reads the writer App's current one from /run/sre-github/token on every
#    call, minted by the token-minter service (homelabia#623, ADR 0038).
# 2. Set the git identity and gh as git's credential helper, in $HOME/.gitconfig: git gets the
#    same rotating token through the shim.
# 3. Run `sre-gateway --check`; on failure print why and exit 2, so `docker logs` says what is
#    missing and compose's restart policy backs off. Then exec the gateway.
set -eu

secrets="${SRE_HARNESS_SECRETS_DIR:-/run/secrets}"

# load <file> <variable>: export the variable from the file if it is not empty. Never prints it.
# An unused secret (the other agent's key, a runner login the site does not use) is an empty file.
load() {
    if [ -s "${secrets}/$1" ]; then
        value="$(cat "${secrets}/$1")"
        export "$2=${value}"
    fi
}

load slack-bot-token SLACK_BOT_TOKEN
load slack-app-token SLACK_APP_TOKEN
load runner-nagios-user SRE_RUNNER_NAGIOS_USER
load runner-nagios-pass SRE_RUNNER_NAGIOS_PASS

case "${SRE_GATEWAY_AGENT:-claude-code}" in
    claude-code) load claude-oauth-token CLAUDE_CODE_OAUTH_TOKEN ;;
    opencode-go) load opencode-api-key OPENCODE_API_KEY ;;
    *) ;;  # --check names the problem
esac
# The backup agent's too, when there is one (homelabia#668, ADR 0043).
case "${SRE_GATEWAY_BACKUP:-}" in
    claude-code/*) load claude-oauth-token CLAUDE_CODE_OAUTH_TOKEN ;;
    *) ;;
esac
unset value

# The uv cache root is a tmpfs, rebuilt at every start: the small metadata directories are copied
# in, and the script environments and their archive are linked to the image's read-only seed.
# The environments themselves cannot be changed. The links can: the agent runs as this user and
# the root is writable (uv locks it), so a replaced link lasts until the container restarts, never
# longer. Closing that needs the agent under its own user, a follow-up (ADR 0036).
cache="${UV_CACHE_DIR:-/opt/sre-harness/uv-cache}"
seed=/opt/sre-harness/uv-seed
if [ -d "${seed}" ] && [ ! -e "${cache}/CACHEDIR.TAG" ]; then
    if [ ! -w "${cache}" ]; then
        echo "ERROR ${cache} is not writable: mount a tmpfs there (uv locks its cache)" >&2
        exit 2
    fi
    for entry in "${seed}"/* "${seed}"/.[!.]*; do
        [ -e "${entry}" ] || continue
        name="$(basename "${entry}")"
        case "${name}" in
            archive-v0 | environments-v2) ln -s "${entry}" "${cache}/${name}" ;;
            *) cp -R "${entry}" "${cache}/${name}" ;;
        esac
    done
fi

if [ ! -d "${HOME}" ] || [ ! -w "${HOME}" ]; then
    echo "ERROR ${HOME} is not a writable directory: mount the gateway home (/var/lib/sre-harness/gateway)" >&2
    exit 2
fi

git config --global user.name "${SRE_GIT_NAME:-sre-harness}"
git config --global user.email "${SRE_GIT_EMAIL:-sre-harness@users.noreply.github.com}"
# Replace, not set: the helper has two values (reset, then gh), and the home outlives restarts.
git config --global --replace-all credential.https://github.com.helper ""
git config --global --add credential.https://github.com.helper "!gh auth git-credential"

if ! sre-gateway --check; then
    exit 2
fi
exec sre-gateway "$@"
