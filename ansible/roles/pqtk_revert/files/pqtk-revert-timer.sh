#!/bin/sh
# Schedule or cancel the automatic revert of a PQTK role (specs/07, SSH-R29).
# The timer is two unit files on disk with a fixed time, so it survives a restart of
# the host: after a restart in the window, systemd runs the revert at its time, or at
# once when the time passed while the host was down (`Persistent=true`).
#
#   pqtk-revert-timer.sh schedule <unit> <seconds> <program> [argument...]
#   pqtk-revert-timer.sh cancel <unit>
#
# A unit name and each word of the command must have no space and no quote.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
action=${1:?schedule or cancel}
unit=${2:?the unit name}
case $unit in
    pqtk-*[!A-Za-z0-9_.-]* | *[!A-Za-z0-9_.-]*) echo "not a unit name: $unit" >&2; exit 2 ;;
    pqtk-*) ;;
    *) echo "the unit name must start with pqtk-: $unit" >&2; exit 2 ;;
esac
dir=/etc/systemd/system

cancel() {
    systemctl disable --now "$unit.timer" >/dev/null 2>&1 || true
    rm -f "$dir/$unit.timer" "$dir/$unit.service"
    systemctl daemon-reload
    systemctl reset-failed "$unit.service" >/dev/null 2>&1 || true
}

case $action in
    cancel)
        cancel
        ;;
    schedule)
        seconds=${3:?the seconds}
        shift 3
        [ "$#" -ge 1 ] || { echo "no command" >&2; exit 2; }
        case $seconds in '' | *[!0-9]*) echo "not a number of seconds: $seconds" >&2; exit 2 ;; esac
        for word in "$@"; do
            case $word in *[!A-Za-z0-9_./:@=+-]*) echo "not a plain word: $word" >&2; exit 2 ;; esac
        done
        cancel
        at=$(date -u -d "+$seconds seconds" '+%Y-%m-%d %H:%M:%S UTC')
        umask 022
        cat >"$dir/$unit.service" <<UNIT
# Written by a PQTK role: the automatic revert. The role removes this file after its
# confirmation; the revert removes it after its run.
[Unit]
Description=PQTK automatic revert ($unit)

[Service]
Type=oneshot
ExecStart=$*
UNIT
        cat >"$dir/$unit.timer" <<UNIT
# Written by a PQTK role: the time of the automatic revert. See $unit.service.
[Unit]
Description=PQTK automatic revert timer ($unit)

[Timer]
OnCalendar=$at
AccuracySec=1s
Persistent=true

[Install]
WantedBy=timers.target
UNIT
        systemctl daemon-reload
        systemctl enable --now "$unit.timer" >/dev/null 2>&1
        ;;
    *)
        echo "schedule or cancel, not: $action" >&2
        exit 2
        ;;
esac
