"""The SSH client fragment for a workstation (specs/07, Part 4).

The tool asks the ``ssh`` binary of this host what it knows and what it uses now.
It takes each hybrid algorithm of ``profiles.toml`` that the binary knows; it has no
table of versions. It writes no file: the user puts the fragment into place.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from typing import Any

from pqtk_config import data
from pqtk_config.detect import Runner, local_runner

PROFILES = ("pq-required", "compat")


class SshClientError(ValueError):
    """The request is not possible on this host."""


@dataclass(frozen=True)
class Fragment:
    text: str
    kex: list[str]
    host_keys: list[str]
    warnings: list[str]


def ssh_data() -> dict[str, Any]:
    """The ``[ssh]`` table of ``profiles.toml``."""
    table: dict[str, Any] = tomllib.loads(data._read("profiles.toml"))["ssh"]
    return table


def _option(config: str, name: str) -> list[str]:
    for line in config.splitlines():
        key, _, value = line.strip().partition(" ")
        if key.lower() == name:
            return value.split(",")
    return []


def fragment(
    known_kex: list[str],
    known_keys: list[str],
    current_kex: list[str],
    current_host_keys: list[str],
    profile: str,
    table: dict[str, Any],
) -> Fragment:
    """Make the fragment from the facts of one ``ssh`` binary."""
    if profile not in PROFILES:
        raise SshClientError(f"SSH has no profile {profile!r}: use pq-required or compat")
    hybrid = [name for name in table["hybrid_kex"] if name in known_kex]
    if not hybrid:
        raise SshClientError(
            "this ssh has no hybrid key exchange algorithm; OpenSSH 9.0 or later has one"
        )
    classical = [name for name in current_kex if name not in table["hybrid_kex"]]
    kex = hybrid if profile == "pq-required" else hybrid + classical
    pq_keys = [name for name in table["hybrid_host_keys"] if name in known_keys]
    host_keys: list[str] = []
    if pq_keys and current_host_keys and profile == "pq-required":
        host_keys = pq_keys + [n for n in current_host_keys if n not in table["hybrid_host_keys"]]
    lines = [f"# Made by pqtk-config ssh-client. Profile: {profile}.", "Host *"]
    lines.append("    KexAlgorithms " + ",".join(kex))
    if host_keys:
        lines.append("    HostKeyAlgorithms " + ",".join(host_keys))
    warnings = []
    if profile == "pq-required":
        warnings.append("with this fragment, ssh refuses a server that has no hybrid key exchange")
    else:
        warnings.append(
            "compat keeps the classical key exchange algorithms: a session that uses one "
            "is not protected"
        )
    if not pq_keys:
        warnings.append(
            "this ssh has no PQ host key type (OpenSSH 10.6 or later has one): "
            "it cannot detect a forged classical host key"
        )
    return Fragment("\n".join(lines) + "\n", kex, host_keys, warnings)


def for_this_host(profile: str, run: Runner = local_runner) -> Fragment:
    """Ask the ``ssh`` binary of this host, and make its fragment."""
    known_kex = run(["ssh", "-Q", "kex"])
    known_keys = run(["ssh", "-Q", "key"])
    # `-F none`: the defaults of the binary, not a config that this tool wrote before.
    config = run(["ssh", "-F", "none", "-G", "localhost"])
    if known_kex is None or known_keys is None or config is None:
        raise SshClientError("found no ssh command on this host")
    return fragment(
        known_kex.split(),
        known_keys.split(),
        _option(config, "kexalgorithms"),
        _option(config, "hostkeyalgorithms"),
        profile,
        ssh_data(),
    )
