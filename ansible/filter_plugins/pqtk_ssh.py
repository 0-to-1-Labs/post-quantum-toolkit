"""Filters for the SSH playbooks (specs/07).

The facts script on the host prints lines; these filters turn them into the report.
Every algorithm class comes from the `[ssh]` table of `profiles.toml`: no list of
algorithms is in this file. The filters run on the controller only.
"""

from __future__ import annotations

import re
import tomllib
from typing import Any

# `ssh-keygen -l` prints the key type in brackets at the end of the line.
_PRINT = re.compile(r"^(\d+) (\S+) (.*) \(([^()]+)\)$")
_VERSION = re.compile(r"OpenSSH_(\d+)\.(\d+)")
# A key that is weak against the attacks of today (SSH-R15). The class is a
# different statement: each classical key has the same class, whatever its size.
_RSA_MIN_BITS = 3072


def from_toml(text: str) -> dict[str, Any]:
    """Parse TOML text. Ansible has no filter for it."""
    return tomllib.loads(text)


def version_tuple(banner: str) -> tuple[int, int] | None:
    """The OpenSSH version of an `ssh -V` line, or None."""
    match = _VERSION.search(banner)
    return (int(match.group(1)), int(match.group(2))) if match else None


def key_class(key_type: str) -> str:
    """The class of a key type that `ssh-keygen -l` printed: hybrid, classical, or unknown."""
    name = key_type.upper()
    if name.startswith("MLDSA"):
        return "hybrid"
    if name.split("-")[0] in {"RSA", "DSA", "ECDSA", "ED25519"}:
        return "classical"
    return "unknown"


def _key(print_line: str) -> dict[str, Any]:
    match = _PRINT.match(print_line.strip())
    if not match:
        return {"type": "unknown", "bits": None, "fingerprint": None, "class": "unknown",
                "weak": False}  # fmt: skip
    bits, fingerprint, _comment, key_type = match.groups()
    name = key_type.upper()
    weak = name == "DSA" or (name == "RSA" and int(bits) < _RSA_MIN_BITS)
    return {"type": key_type, "bits": int(bits), "fingerprint": fingerprint,
            "class": key_class(key_type), "weak": weak}  # fmt: skip


def _classes(algorithms: list[str], hybrid: set[str]) -> list[str]:
    return ["hybrid" if name in hybrid else "classical" for name in algorithms]


def _is_algorithm(name: str) -> bool:
    # The server list can end with protocol flags. They are not algorithms.
    return not name.startswith(("ext-info-", "kex-strict-"))


def parse_facts(text: str, ssh_data: dict[str, Any], min_version: str) -> dict[str, Any]:
    """Turn the output of `pqtk-ssh-facts.sh` into the report entry of one host."""
    hybrid = set(ssh_data["hybrid_kex"])
    host: dict[str, Any] = {
        "openssh": None,
        "openssh_version": None,
        "server": {},
        "client": {},
        "kex_supported": [],
        "key_types_supported": [],
        "host_keys": [],
        "user_keys": [],
        "fips": None,
        "service": None,
        "client_dropin_dir": None,
        "host_certificates": False,
        "key_use_log": None,
        "dropin_dir": None,
        "crypto_policy": None,
        "errors": [],
        "findings": [],
    }
    complete = False
    last_use: dict[tuple[str, str], str] = {}
    for raw in text.splitlines():
        fields = raw.rstrip("\r").split("\t")
        kind, rest = fields[0], fields[1:]
        if kind == "version" and rest:
            host["openssh"] = rest[0]
            found = version_tuple(rest[0])
            host["openssh_version"] = f"{found[0]}.{found[1]}" if found else None
        elif kind == "kex-known" and rest:
            host["kex_supported"].append(rest[0])
        elif kind == "key-known" and rest:
            host["key_types_supported"].append(rest[0])
        elif kind == "server" and len(rest) == 2:
            option = "pubkeyacceptedalgorithms" if rest[0] == "pubkeyacceptedkeytypes" else rest[0]
            host["server"][option] = [name for name in rest[1].split(",") if _is_algorithm(name)]
        elif kind == "client" and len(rest) == 2:
            host["client"][rest[0]] = rest[1].split(",")
        elif kind == "hostkey" and len(rest) == 2:
            host["host_keys"].append({"file": rest[0], **_key(rest[1])})
        elif kind == "userkey" and len(rest) == 3:
            host["user_keys"].append({"owner": rest[0], "file": rest[1], **_key(rest[2])})
        elif kind == "fips" and rest:
            host["fips"] = rest[0].strip() == "1"
        elif kind == "host-certificates":
            host["host_certificates"] = True
        elif kind == "client-dropin-dir" and rest:
            host["client_dropin_dir"] = rest[0]
        elif kind == "keyuse-log" and rest:
            host["key_use_log"] = rest[0]
        elif kind == "keyuse" and len(rest) == 3:
            # The log is in the order of time, so the last line of a key stays.
            last_use[(rest[0], rest[1])] = rest[2]
        elif kind == "service" and rest:
            host["service"] = rest[0]
        elif kind == "dropin-dir" and rest:
            host["dropin_dir"] = rest[0]
        elif kind == "crypto-policy" and rest:
            host["crypto_policy"] = rest[0] or None
        elif kind in {"error", "skipped"}:
            host["errors"].append(" ".join(rest))
        elif kind == "end":
            complete = True
    if not complete:
        host["errors"].append("the facts script did not finish")

    # `None`: the log has no login with this key. That is not proof of no use: a log has an end.
    for key in host["user_keys"]:
        key["last_use"] = last_use.get((key["owner"], key["fingerprint"]))

    server_kex = host["server"].get("kexalgorithms", [])
    client_kex = host["client"].get("kexalgorithms", [])
    host["server"]["kex_classes"] = _classes(server_kex, hybrid)
    host["client"]["kex_classes"] = _classes(client_kex, hybrid)
    host["client"]["has_hybrid"] = any(name in hybrid for name in client_kex)
    host["kex_hybrid_supported"] = [
        name for name in ssh_data["hybrid_kex"] if name in host["kex_supported"]
    ]
    host["pq_host_key_supported"] = any(
        name in host["key_types_supported"] for name in ssh_data["hybrid_host_keys"]
    )

    found = version_tuple(host["openssh"] or "")
    floor = tuple(int(part) for part in min_version.split("."))
    findings: list[str] = host["findings"]
    reason = None
    if found is None:
        reason = "The OpenSSH version is not known."
    elif found < floor:
        reason = f"OpenSSH {host['openssh_version']} is older than {min_version}."
    elif not host["kex_hybrid_supported"]:
        reason = "This OpenSSH has no hybrid key exchange algorithm."
    elif host["fips"]:
        reason = "The host is in FIPS mode."
    elif not host["service"]:
        reason = "The host has no systemd service for sshd, so no automatic revert is possible."
    elif not host["crypto_policy"] and not host["dropin_dir"]:
        reason = "The main sshd_config does not include the directory sshd_config.d."
    host["role_supported"] = reason is None
    if reason:
        findings.append(f"{reason} The hardening role changes nothing on this host.")

    # The host key role needs the PQ key type also (SSH-R16).
    key_reason = None
    if not host["pq_host_key_supported"]:
        key_reason = (
            f"OpenSSH {host['openssh_version'] or 'of this host'} has no PQ host key type "
            "(it is in OpenSSH 10.6 and later). No fix exists on this version."
        )
    elif host["fips"]:
        key_reason = "The host is in FIPS mode."
    elif host["host_certificates"]:
        key_reason = (
            "The host has host certificates. A new host key needs a certificate from your CA "
            "before a client trusts it; this role does not sign."
        )
    elif not host["service"]:
        key_reason = "The host has no systemd service for sshd, so no automatic revert is possible."
    elif not host["dropin_dir"]:
        key_reason = "The main sshd_config does not include the directory sshd_config.d."
    host["hostkey_role_supported"] = key_reason is None
    if key_reason:
        findings.append(f"{key_reason} The host key role changes nothing on this host.")
    # A host that knows the PQ key type and does not accept it for a user login: a
    # crypto policy keeps it out of the list (tested 2026-12-06, Fedora 45).
    accepted = host["server"].get("pubkeyacceptedalgorithms", [])
    host["pq_user_keys_accepted"] = any(name in accepted for name in ssh_data["hybrid_host_keys"])
    if host["pq_host_key_supported"] and accepted and not host["pq_user_keys_accepted"]:
        findings.append(
            "The server refuses a login with a PQ user key: PubkeyAcceptedAlgorithms has no PQ "
            "type. The host key role can add it (pqtk_ssh_accept_pq_user_keys=true)."
        )

    classes = host["server"]["kex_classes"]
    if "hybrid" not in classes:
        findings.append("The server offers no hybrid key exchange. No session is protected.")
    elif "classical" in classes:
        findings.append(
            "The server offers a classical key exchange also. "
            "A session of a client that negotiates it is not protected."
        )
    if client_kex and not host["client"]["has_hybrid"]:
        findings.append(
            "The SSH client of this host offers no hybrid key exchange. "
            "It cannot connect to a server with the profile pq-required."
        )
    if host["host_keys"] and all(key["class"] != "hybrid" for key in host["host_keys"]):
        findings.append(
            "Each host key is classical. No host key has protection against a forged signature."
        )
    for kind, keys in (("host key", host["host_keys"]), ("user key", host["user_keys"])):
        weak = [key for key in keys if key["weak"]]
        if weak:
            findings.append(f"{len(weak)} {kind}(s) are weak against the attacks of today.")
    return host


def report_table(report: dict[str, Any]) -> str:
    """The fleet report as a plain text table, one row per host, then the findings."""
    header = ("host", "OpenSSH", "server kex", "probe", "client hybrid", "host keys", "user keys",
              "role")  # fmt: skip
    rows = [header]
    for name, host in sorted(report["hosts"].items()):
        classes = host["server"].get("kex_classes", [])
        if not classes:
            server = "unknown"
        elif "hybrid" not in classes:
            server = "classical"
        elif "classical" in classes:
            server = "hybrid first" if classes[0] == "hybrid" else "classical first"
        else:
            server = "hybrid only"
        probe = (host.get("probe") or {}).get("predicted_kex_class") or "no result"

        def count(keys: list[dict[str, Any]]) -> str:
            parts = [f"{len(keys)}"]
            hybrid = sum(1 for key in keys if key["class"] == "hybrid")
            weak = sum(1 for key in keys if key["weak"])
            parts.append(f"{hybrid} hybrid")
            if weak:
                parts.append(f"{weak} weak")
            return ", ".join(parts)

        rows.append((
            name,
            host.get("openssh_version") or "unknown",
            server,
            probe,
            "yes" if host["client"].get("has_hybrid") else "no",
            count(host["host_keys"]),
            count(host["user_keys"]),
            "can run" if host["role_supported"] else "stops",
        ))  # fmt: skip
    widths = [max(len(row[index]) for row in rows) for index in range(len(header))]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
             for row in rows]  # fmt: skip
    lines.insert(1, "  ".join("-" * width for width in widths))
    lines.append("")
    for name, host in sorted(report["hosts"].items()):
        for finding in [*host["findings"], *(f"error: {text}" for text in host["errors"])]:
            lines.append(f"{name}: {finding}")
    return "\n".join(lines) + "\n"


def kex_plan(host: dict[str, Any], profile: str) -> dict[str, Any]:
    """The key exchange list that the hardening role sets on one host (SSH-R3).

    `pq-required`: each hybrid algorithm that the OpenSSH of the host knows, in the order
    of `profiles.toml`. `compat`: the same, then the classical algorithms that the
    server has now. On a host with a system crypto policy, the policy makes the list;
    the role then checks the result with `sshd -T`.
    """
    if profile not in {"pq-required", "compat"}:
        raise ValueError(f"the SSH role has no profile {profile!r}: use pq-required or compat")
    hybrid = list(host["kex_hybrid_supported"])
    now = host["server"].get("kexalgorithms", [])
    classical = [
        name for name, cls in zip(now, host["server"]["kex_classes"], strict=True)
        if cls == "classical"
    ]  # fmt: skip
    wanted = hybrid if profile == "pq-required" else hybrid + classical
    return {
        "profile": profile,
        "method": "policy" if host["crypto_policy"] else "dropin",
        "kexalgorithms": wanted,
        "dropin": "# Written by the PQTK role pqtk_ssh_kex. Profile: " + profile + ".\n"
        "KexAlgorithms " + ",".join(wanted) + "\n",
    }


def kex_check(effective: str, ssh_data: dict[str, Any], profile: str) -> str:
    """Check the `sshd -T` output against the profile. Return '' or the reason of the failure."""
    hybrid = set(ssh_data["hybrid_kex"])
    names: list[str] = []
    for raw in effective.splitlines():
        option, _, value = raw.strip().partition(" ")
        if option.lower() == "kexalgorithms":
            names = [name for name in value.split(",") if _is_algorithm(name)]
            break
    if not names:
        return "sshd -T gave no KexAlgorithms line"
    classical = [name for name in names if name not in hybrid]
    if profile == "pq-required" and classical:
        return "the effective list has a classical algorithm: " + ",".join(classical)
    if names[0] not in hybrid:
        return f"the effective list starts with a classical algorithm: {names[0]}"
    return ""


def hostkey_plan(
    host: dict[str, Any],
    ssh_data: dict[str, Any],
    profile: str,
    step: str,
    paths: dict[str, str],
    accept_pq_user_keys: bool = False,
) -> dict[str, Any]:
    """The host keys and the `HostKeyAlgorithms` list that the host key role sets (SSH-R7).

    Step `add`: the PQ key and the new RSA key come first, and each old key stays.
    Step `remove`: only the two new keys stay. `paths` has the two key files.
    `accept_pq_user_keys` adds the PQ type to `PubkeyAcceptedAlgorithms` also, in front
    of the list that the server has now (SSH-R30).
    """
    if profile not in {"pq-required", "compat"}:
        raise ValueError(f"the SSH role has no profile {profile!r}: use pq-required or compat")
    if step not in {"add", "remove"}:
        raise ValueError(f"the host key role has no step {step!r}: use add or remove")
    pq_names = [n for n in ssh_data["hybrid_host_keys"] if n in host["key_types_supported"]]
    now = host["server"].get("hostkeyalgorithms", [])
    classical = [name for name in now if name not in ssh_data["hybrid_host_keys"]]
    if not pq_names or not classical or not host["host_keys"]:
        # Fail closed: a list from incomplete facts can lock each client out.
        raise ValueError("the facts of the host have no host key list: the role cannot plan")
    new_keys = [paths["pq"], paths["rsa"]]
    current = [key["file"].removesuffix(".pub") for key in host["host_keys"]]
    old = [file for file in current if file not in new_keys]
    if step == "remove":
        # The RSA key signs with SHA-2 only. `ssh-rsa` is the SHA-1 form.
        classical = [name for name in classical if name.startswith("rsa-sha2-")]
        old = []
    algorithms = pq_names + classical if profile == "pq-required" else classical + pq_names
    keys = new_keys + old
    accepted: list[str] = []
    if accept_pq_user_keys:
        now_accepted = host["server"].get("pubkeyacceptedalgorithms", [])
        if not now_accepted:
            raise ValueError("the facts of the host have no PubkeyAcceptedAlgorithms list")
        rest = [name for name in now_accepted if name not in ssh_data["hybrid_host_keys"]]
        accepted = pq_names + rest
    lines = [
        f"# Written by the PQTK role pqtk_ssh_hostkeys. Profile: {profile}. Step: {step}.",
        "HostKeyAlgorithms " + ",".join(algorithms),
        *(f"HostKey {file}" for file in keys),
        *(["PubkeyAcceptedAlgorithms " + ",".join(accepted)] if accepted else []),
    ]
    return {
        "step": step,
        "pubkeyacceptedalgorithms": accepted,
        "hostkeyalgorithms": algorithms,
        "hostkeys": keys,
        "old": [file for file in current if file not in new_keys],
        "dropin": "\n".join(lines) + "\n",
    }


def hostkey_check(effective: str, plan: dict[str, Any]) -> str:
    """Check the `sshd -T` output against the host key plan. Return '' or the reason."""
    keys: list[str] = []
    algorithms: list[str] = []
    accepted: list[str] = []
    for raw in effective.splitlines():
        option, _, value = raw.strip().partition(" ")
        if option.lower() == "hostkey":
            keys.append(value)
        elif option.lower() == "hostkeyalgorithms":
            algorithms = value.split(",")
        elif option.lower() == "pubkeyacceptedalgorithms":
            accepted = value.split(",")
    if plan.get("pubkeyacceptedalgorithms") and accepted != plan["pubkeyacceptedalgorithms"]:
        return "the effective PubkeyAcceptedAlgorithms list is not the planned one"
    if keys != plan["hostkeys"]:
        return "the effective host keys are not the planned ones: " + ",".join(keys)
    if algorithms != plan["hostkeyalgorithms"]:
        return "the effective HostKeyAlgorithms list is not the planned one"
    return ""


def client_plan(host: dict[str, Any], ssh_data: dict[str, Any], profile: str) -> dict[str, Any]:
    """The settings of the SSH client of one host (specs/07, Part 4).

    The same rule as `pqtk_config.ssh_client.fragment`; a unit test compares the two.
    """
    if profile not in {"pq-required", "compat"}:
        raise ValueError(f"the SSH role has no profile {profile!r}: use pq-required or compat")
    hybrid = list(host["kex_hybrid_supported"])
    if not hybrid:
        raise ValueError("the SSH client of this host has no hybrid key exchange algorithm")
    now = host["client"].get("kexalgorithms", [])
    classical = [name for name in now if name not in ssh_data["hybrid_kex"]]
    kex = hybrid if profile == "pq-required" else hybrid + classical
    pq_keys = [n for n in ssh_data["hybrid_host_keys"] if n in host["key_types_supported"]]
    keys_now = host["client"].get("hostkeyalgorithms", [])
    host_keys: list[str] = []
    if pq_keys and keys_now and profile == "pq-required":
        host_keys = pq_keys + [n for n in keys_now if n not in ssh_data["hybrid_host_keys"]]
    policy = bool(host["crypto_policy"])
    lines = [f"# Written by the PQTK role pqtk_ssh_client. Profile: {profile}.", "Host *"]
    if not policy:
        lines.append("    KexAlgorithms " + ",".join(kex))
    if host_keys:
        lines.append("    HostKeyAlgorithms " + ",".join(host_keys))
    return {
        "profile": profile,
        "method": "policy" if policy else "dropin",
        "kexalgorithms": kex,
        "hostkeyalgorithms": host_keys,
        # On a host with a crypto policy and no PQ key type, the file has no setting.
        "dropin": "\n".join(lines) + "\n" if len(lines) > 2 else "",
    }


def user_key_text(report: dict[str, Any]) -> str:
    """The user keys of the fleet with their last use, and what a user does (SSH-R8)."""
    lines = [
        "User keys of the fleet",
        "",
        "A user key is a signature key. A classical key has no protection against a forged",
        "signature, whatever its size. Only the user can replace a user key.",
        "",
    ]
    total = {"keys": 0, "hybrid": 0, "classical": 0, "weak": 0}
    pq_hosts = []
    for name, host in sorted(report["hosts"].items()):
        if host["pq_host_key_supported"]:
            pq_hosts.append(name)
        for key in host["user_keys"]:
            total["keys"] += 1
            total[key["class"] if key["class"] in total else "classical"] += 1
            total["weak"] += 1 if key["weak"] else 0
            marks = key["class"] + (", weak" if key["weak"] else "")
            used = key["last_use"] or "no login in the log"
            lines.append(
                f"{name}  {key['owner']}  {key['type']} {key['bits']}  {marks}  "
                f"{key['fingerprint']}  last use: {used}  {key['file']}"
            )
    lines += [
        "",
        f"Keys: {total['keys']}. Hybrid: {total['hybrid']}. Classical: {total['classical']}. "
        f"Weak today: {total['weak']}.",
        "",
        "What a user does:",
        "1. On a client with OpenSSH 10.6 or later, make a key: ssh-keygen -t mldsa44-ed25519",
        "2. Add the new public key to authorized_keys on each host that knows the type.",
        "3. Log in with the new key. Then remove the line of the old key on these hosts.",
        "4. Run the assess playbook again. The numbers above show the progress.",
        "",
        "Hosts that know the PQ key type: " + (", ".join(pq_hosts) if pq_hosts else "none") + ".",
        "A host with OpenSSH older than 10.6 cannot accept the new key. The classical key",
        "stays there; it is a compatibility choice, not a protected state.",
    ]
    return "\n".join(lines) + "\n"


class FilterModule:
    """The Ansible entry point."""

    def filters(self) -> dict[str, Any]:
        return {
            "pqtk_from_toml": from_toml,
            "pqtk_ssh_facts": parse_facts,
            "pqtk_ssh_table": report_table,
            "pqtk_ssh_kex_plan": kex_plan,
            "pqtk_ssh_kex_check": kex_check,
            "pqtk_ssh_hostkey_plan": hostkey_plan,
            "pqtk_ssh_hostkey_check": hostkey_check,
            "pqtk_ssh_client_plan": client_plan,
            "pqtk_ssh_user_key_text": user_key_text,
        }
