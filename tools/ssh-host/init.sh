#!/bin/sh
# The first process of a test host (tools/ssh-host/Dockerfile).
# systemd older than 230 needs cgroup v1 and does not start on a cgroup v2 Docker
# host (tested 2026-12-05, Amazon Linux 2, systemd 219). Such a host runs sshd
# alone; the tests use it only for "report and stop" (SSH-R10).
set -eu
version=$(systemctl --version 2>/dev/null | sed -n '1s/^systemd \([0-9]*\).*/\1/p')
if [ "${version:-0}" -ge 230 ]; then
    exec /sbin/init
fi
ssh-keygen -A >/dev/null
mkdir -p /run/sshd
exec /usr/sbin/sshd -D -e
