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
        "dropin_dir": None,
        "crypto_policy": None,
        "errors": [],
        "findings": [],
    }
    complete = False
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


class FilterModule:
    """The Ansible entry point."""

    def filters(self) -> dict[str, Any]:
        return {
            "pqtk_from_toml": from_toml,
            "pqtk_ssh_facts": parse_facts,
            "pqtk_ssh_table": report_table,
            "pqtk_ssh_kex_plan": kex_plan,
            "pqtk_ssh_kex_check": kex_check,
        }
