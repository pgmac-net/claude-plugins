#!/bin/sh
#
# Send the alerting canary notification (pgmac-net/ansible#385, homelabia#504).
# Writes one Nagios external command to the command pipe; Nagios then sends a
# custom notification for <host>;alerting-canary to the canary contact, and the
# notify scripts record each successful delivery for alerting_probe.py to read.
#
# Opening a FIFO blocks until Nagios reads it, so a dead Nagios would hang this
# forever: the write is bounded by timeout. Failing here is fine - the probe
# sees no fresh delivery and reports it.
#
# Usage: send_alerting_canary.sh [-e SECONDS] [-d SECONDS] COMMAND_FILE HOST
#   -e SECONDS  keep running and send every SECONDS (the probe stack's container
#               uses this in place of a systemd timer); without it, send once
#   -d SECONDS  wait this long before the first send in -e mode (default 120,
#               so Nagios is up after a boot)

usage() {
    echo "usage: $0 [-e SECONDS] [-d SECONDS] COMMAND_FILE HOST" >&2
    exit 2
}

EVERY=""
DELAY=120
while getopts "e:d:" opt; do
    case "${opt}" in
        e) EVERY="${OPTARG}" ;;
        d) DELAY="${OPTARG}" ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[ "$#" -eq 2 ] || usage
CMD_FILE="$1"
HOST="$2"

send() {
    LINE="[$(date +%s)] SEND_CUSTOM_SVC_NOTIFICATION;${HOST};alerting-canary;0;sre-harness;hourly canary"
    if [ ! -p "${CMD_FILE}" ]; then
        echo "ERROR: ${CMD_FILE} is not a named pipe - is Nagios running?" >&2
        return 1
    fi
    # shellcheck disable=SC2016  # $1 and $2 belong to the inner sh, not this one
    if timeout 10 sh -c 'printf "%s\n" "$1" >"$2"' sh "${LINE}" "${CMD_FILE}"; then
        echo "sent: ${LINE}"
    else
        echo "ERROR: could not write to ${CMD_FILE} within 10s - Nagios not reading?" >&2
        return 1
    fi
}

if [ -z "${EVERY}" ]; then
    send
    exit $?
fi

# Loop mode: a failed send is logged and retried at the next interval, never fatal.
# sleep runs in the background so a TERM from `docker stop` is handled at once.
trap 'exit 0' TERM INT
sleep "${DELAY}" &
wait $!
while :; do
    send || true
    sleep "${EVERY}" &
    wait $!
done
