#!/bin/sh
# sre-gateway container entrypoint (homelabia#622, ADR 0036).
#
# 1. Read the secrets compose mounts in /run/secrets into the environment variables the gateway
#    already reads. The gateway takes the Slack tokens, the runner login and the OpenCode key out
#    of its environment before any agent starts; GH_TOKEN and the Claude token stay, because the
#    agent's own gh, git and Claude Code use them. Only the selected agent's model key is read.
# 2. Set the git identity and gh as git's credential helper, in $HOME/.gitconfig.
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
load github-token GH_TOKEN

case "${SRE_GATEWAY_AGENT:-claude-code}" in
    claude-code) load claude-oauth-token CLAUDE_CODE_OAUTH_TOKEN ;;
    opencode-go) load opencode-api-key OPENCODE_API_KEY ;;
    *) ;;  # --check names the problem
esac
unset value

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
