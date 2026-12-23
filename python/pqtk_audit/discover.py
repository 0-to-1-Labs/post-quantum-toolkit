"""Find the TLS endpoints of a cluster from its API objects. No network access here.

Three kinds have endpoints: an `Ingress` with a `tls` section, a `Gateway` with an HTTPS or
TLS listener, and a `Service` of the type `LoadBalancer`. A Service does not say which of
its ports has TLS, so each TCP port is an endpoint and the probe decides.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Endpoint:
    kind: str
    namespace: str
    name: str
    target: str
    """host:port for the probe. Empty when the object has no address."""
    sni: str = ""
    reason: str = ""
    """Why the endpoint has no target."""


def _addresses(entries: list[dict[str, Any]], *keys: str) -> list[str]:
    return [str(entry[key]) for entry in entries for key in keys if entry.get(key)][:1]


def _host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def from_services(items: list[dict[str, Any]], domain: str = "svc") -> list[Endpoint]:
    found = []
    for item in items:
        if item.get("spec", {}).get("type") != "LoadBalancer":
            continue
        meta = item["metadata"]
        for port in item["spec"].get("ports", []):
            if port.get("protocol", "TCP") != "TCP":
                continue
            target = f"{meta['name']}.{meta['namespace']}.{domain}:{port['port']}"
            found.append(Endpoint("Service", meta["namespace"], meta["name"], target))
    return found


def from_ingresses(items: list[dict[str, Any]]) -> list[Endpoint]:
    found = []
    for item in items:
        meta = item["metadata"]
        hosts = [
            host for tls in item.get("spec", {}).get("tls", []) for host in tls.get("hosts", [])
        ]
        if not item.get("spec", {}).get("tls"):
            continue
        entries = item.get("status", {}).get("loadBalancer", {}).get("ingress", [])
        address = _addresses(entries, "ip", "hostname")
        for host in hosts or [""]:
            if address:
                target = _host_port(address[0], 443)
                found.append(Endpoint("Ingress", meta["namespace"], meta["name"], target, host))
            else:
                reason = "the Ingress has no address in its status"
                found.append(Endpoint("Ingress", meta["namespace"], meta["name"], "", host, reason))
    return found


def from_gateways(items: list[dict[str, Any]]) -> list[Endpoint]:
    found = []
    for item in items:
        meta = item["metadata"]
        address = _addresses(item.get("status", {}).get("addresses", []), "value")
        for listener in item.get("spec", {}).get("listeners", []):
            if listener.get("protocol") not in ("HTTPS", "TLS"):
                continue
            host = str(listener.get("hostname", "")).replace("*.", "pqtk-audit.", 1)
            if address:
                target = _host_port(address[0], int(listener["port"]))
                found.append(Endpoint("Gateway", meta["namespace"], meta["name"], target, host))
            else:
                reason = "the Gateway has no address in its status"
                found.append(Endpoint("Gateway", meta["namespace"], meta["name"], "", host, reason))
    return found
