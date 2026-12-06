#!/bin/sh
# Collect the SSH facts of one host (specs/07, Part 1; SSH-R1, SSH-R19).
# This script reads only. It changes no file, and it reads no private key.
# It needs a POSIX shell and the OpenSSH tools only, so it runs on a host
# that is too old for Ansible modules. Run it as root: `sshd -T` needs that.
# Output: one fact per line, fields divided by a tab. The first field is the kind.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH
tab=$(printf '\t')

line() {
    kind=$1
    shift
    out=$kind
    for field in "$@"; do
        out="$out$tab$field"
    done
    printf '%s\n' "$out"
}

line version "$(ssh -V 2>&1 | head -n 1)"

# What the binary knows: the role writes only such an algorithm (SSH-R3).
for name in $(ssh -Q kex 2>/dev/null); do
    line kex-known "$name"
done
for name in $(ssh -Q key 2>/dev/null); do
    line key-known "$name"
done

# The effective server config. `sshd -T` reads the files and prints the result.
# OpenSSH 10.6 prints the option names with capital letters; older versions do not.
if effective=$(sshd -T 2>&1); then
    effective=$(printf '%s\n' "$effective" | awk '{ $1 = tolower($1); print }')
    for option in kexalgorithms hostkeyalgorithms pubkeyacceptedalgorithms pubkeyacceptedkeytypes; do
        value=$(printf '%s\n' "$effective" | sed -n "s/^$option //p" | head -n 1)
        [ -n "$value" ] && line server "$option" "$value"
    done
    hostkeys=$(printf '%s\n' "$effective" | sed -n 's/^hostkey //p')
    # A host certificate binds a host key to a CA. The host key role does not sign.
    if printf '%s\n' "$effective" | grep -q '^hostcertificate '; then
        line host-certificates yes
    fi
    keyfiles=$(printf '%s\n' "$effective" | sed -n 's/^authorizedkeysfile //p' | head -n 1)
else
    line error sshd "$(printf '%s' "$effective" | head -n 1)"
    hostkeys=$(ls /etc/ssh/ssh_host_*_key 2>/dev/null)
    keyfiles=
fi
[ -n "$keyfiles" ] || keyfiles=".ssh/authorized_keys .ssh/authorized_keys2"

# The effective config of the SSH client of this host (SSH-R19).
client=$(ssh -G localhost 2>/dev/null)
for option in kexalgorithms hostkeyalgorithms; do
    value=$(printf '%s\n' "$client" | sed -n "s/^$option //p" | head -n 1)
    [ -n "$value" ] && line client "$option" "$value"
done
if grep -Eiq '^[[:space:]]*Include[[:space:]]+(/etc/ssh/)?ssh_config\.d/\*\.conf' \
    /etc/ssh/ssh_config 2>/dev/null; then
    line client-dropin-dir /etc/ssh/ssh_config.d
fi

# The host keys: the public part only.
for key in $hostkeys; do
    [ -r "$key.pub" ] || continue
    line hostkey "$key.pub" "$(ssh-keygen -l -f "$key.pub" 2>/dev/null | head -n 1)"
done

# The keys in each authorized_keys file. A path with %-tokens, or outside the
# home directory, is not read: the report names it instead.
while IFS=: read -r user _ _ _ _ home _; do
    [ -d "$home" ] || continue
    for pattern in $keyfiles; do
        case $pattern in
            *%*) line skipped authorizedkeysfile "$pattern"; continue ;;
            /*) file=$pattern ;;
            *) file=$home/$pattern ;;
        esac
        [ -f "$file" ] || continue
        ssh-keygen -l -f "$file" 2>/dev/null | while IFS= read -r print; do
            line userkey "$user" "$file" "$print"
        done
    done
done </etc/passwd

# What the hardening role needs: the service name, and the drop-in directory.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    for name in ssh sshd; do
        if systemctl cat "$name.service" >/dev/null 2>&1; then
            line service "$name"
            break
        fi
    done
fi
if grep -Eiq '^[[:space:]]*Include[[:space:]]+(/etc/ssh/)?sshd_config\.d/\*\.conf' \
    /etc/ssh/sshd_config 2>/dev/null; then
    line dropin-dir /etc/ssh/sshd_config.d
fi

# The last login with each user key, where the log of sshd has it (SSH-R8).
# A line of the log: <time> <host> sshd[1]: Accepted publickey for <user> from
# <address> port <port> ssh2: <type> <fingerprint>. Only a time in the ISO form is read.
uses() {
    grep 'Accepted publickey for ' | awk '$1 ~ /^[0-9][0-9][0-9][0-9]-/ {
        for (i = 2; i < NF; i++) if ($i == "for") user = $(i + 1)
        print "keyuse\t" user "\t" $NF "\t" $1
    }'
}
if command -v journalctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    line keyuse-log journal
    journalctl -q --no-pager -o short-iso 2>/dev/null | uses
else
    for log in /var/log/auth.log /var/log/secure; do
        [ -r "$log" ] || continue
        line keyuse-log "$log"
        uses <"$log"
    done
fi

if [ -r /proc/sys/crypto/fips_enabled ]; then
    line fips "$(cat /proc/sys/crypto/fips_enabled)"
fi
if command -v update-crypto-policies >/dev/null 2>&1; then
    line crypto-policy "$(update-crypto-policies --show 2>/dev/null)"
fi
line end ok
