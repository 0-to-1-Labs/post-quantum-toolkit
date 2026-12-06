"""Filters for the distro remediation playbooks (specs/03).

The facts script on the host prints lines; these filters turn them into the report and
into the plan of the role. The filters run on the controller only.
"""

from __future__ import annotations

from typing import Any

# The distributions of version 1 (DST-R1): the id and the version of /etc/os-release.
SUPPORTED = {("debian", "12"), ("ubuntu", "22.04"), ("ubuntu", "24.04")}
# The first OpenSSL with the hybrid groups of the profiles (specs/00-context.md, section 4).
HYBRID_OPENSSL = (3, 5)
# Ports that a web server uses for TLS. The outside check tries each listener among them
# and each listener of a known server.
SERVERS = ("nginx", "haproxy", "apache2")


def _version(text: str) -> tuple[int, ...]:
    parts = []
    for part in text.split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def parse_facts(text: str) -> dict[str, Any]:
    """Turn the output of `pqtk-frontend-facts.sh` into the report entry of one host."""
    host: dict[str, Any] = {
        "os": None,
        "os_version": None,
        "os_name": None,
        "openssl": None,
        "arch": None,
        "systemd": False,
        "servers": [],
        "listeners": [],
        "certificates": [],
        "key_files": [],
        "runtimes": [],
        "nft": None,
        "frontend": None,
        "errors": [],
        "findings": [],
    }
    complete = False
    for raw in text.splitlines():
        fields = raw.rstrip("\r").split("\t")
        kind, rest = fields[0], fields[1:]
        if kind == "os" and len(rest) == 3:
            host["os"], host["os_version"], host["os_name"] = rest
        elif kind in ("openssl", "arch", "nft") and rest:
            host[kind] = rest[0]
        elif kind == "systemd":
            host["systemd"] = True
        elif kind == "server" and len(rest) == 2:
            host["servers"].append({"name": rest[0], "version": rest[1]})
        elif kind == "listen" and len(rest) == 2 and rest[0].isdigit():
            host["listeners"].append({"port": int(rest[0]), "program": rest[1]})
        elif kind == "cert" and len(rest) == 2:
            host["certificates"].append({"server": rest[0], "file": rest[1]})
        elif kind == "key" and len(rest) == 2:
            host["key_files"].append({"server": rest[0], "file": rest[1]})
        elif kind == "runtime" and len(rest) == 2:
            host["runtimes"].append({"name": rest[0], "version": rest[1]})
        elif kind == "frontend" and len(rest) == 3:
            host["frontend"] = {"method": rest[0], "active": rest[1] == "yes",
                                "port_moved": rest[2] == "yes"}  # fmt: skip
        elif kind == "end":
            complete = True
    if not complete:
        host["errors"].append("the facts script did not finish")

    host["supported"] = (host["os"], host["os_version"]) in SUPPORTED
    host["openssl_has_hybrid"] = _version(host["openssl"] or "") >= HYBRID_OPENSSL
    findings: list[str] = host["findings"]
    if not host["openssl_has_hybrid"]:
        findings.append(
            f"OpenSSL {host['openssl']} has no hybrid group. A server that uses it cannot give "
            "post-quantum key exchange; tools on this host that use it (curl, monitoring checks) "
            "cannot connect to a front end with the profile pq-required."
        )
    if not host["supported"]:
        findings.append(
            f"{host['os_name']} is not a distribution of version 1 of the role. "
            "The role changes nothing on this host."
        )
    return host


def probe_ports(host: dict[str, Any]) -> list[int]:
    """The ports for the outside check: each listener of a known server, but not port 80."""
    ports = {
        entry["port"]
        for entry in host["listeners"]
        if entry["program"] in (*SERVERS, "nginx:", "pqtk-frontend") or entry["port"] in (443, 8443)
    }
    return sorted(ports - {80})


def add_probes(host: dict[str, Any], results: list[dict[str, Any]]) -> dict[str, Any]:
    """Add the outside check of each port: the group that the probe negotiated, and its class."""
    probes = []
    for result in results:
        probes.append({
            "port": result.get("port"),
            "ok": bool(result.get("ok")),
            "negotiated_group": result.get("negotiated_group"),
            "group_class": result.get("group_class"),
            "error": result.get("error"),
        })  # fmt: skip
    findings = list(host["findings"])
    for probe in probes:
        if probe["ok"] and probe["group_class"] != "hybrid":
            findings.append(
                f"Port {probe['port']}: the probe negotiated {probe['negotiated_group']}, a "
                f"{probe['group_class']} group. A recorded session of this port has no protection."
            )
    return {**host, "probes": probes, "findings": findings}


def with_port(pair: tuple[dict[str, Any], int]) -> dict[str, Any]:
    """Put the port of a probe run into its result."""
    result, port = pair
    return {**result, "port": port}


def report_table(report: dict[str, Any]) -> str:
    """The fleet report as plain text: one row per host and TLS port, then the findings."""
    header = ("host", "system", "OpenSSL", "server", "port", "negotiated group", "front end")
    rows = [header]
    for name, host in sorted(report["hosts"].items()):
        servers = ", ".join(f"{s['name']} {s['version'].split('-')[0]}" for s in host["servers"])
        frontend = "none"
        if host["frontend"]:
            state = "active" if host["frontend"]["active"] else "not active"
            moved = (
                "public port moved" if host["frontend"]["port_moved"] else "public port not moved"
            )
            frontend = f"method {host['frontend']['method']}, {state}, {moved}"
        probes = host.get("probes") or [{"port": "-", "ok": False, "error": "no TLS port found"}]
        for probe in probes:
            group = (
                f"{probe['negotiated_group']} ({probe['group_class']})"
                if probe["ok"]
                else "no handshake"
            )
            rows.append((
                name, f"{host['os']} {host['os_version']}", host["openssl"] or "unknown",
                servers or "none", str(probe["port"]), group, frontend,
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


class FilterModule:
    """The Ansible entry point."""

    def filters(self) -> dict[str, Any]:
        return {
            "pqtk_frontend_facts": parse_facts,
            "pqtk_frontend_ports": probe_ports,
            "pqtk_frontend_probes": add_probes,
            "pqtk_frontend_with_port": with_port,
            "pqtk_frontend_table": report_table,
        }
