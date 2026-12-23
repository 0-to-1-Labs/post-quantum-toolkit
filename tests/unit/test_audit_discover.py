"""Spec 04, Part 3: which API objects are TLS endpoints (K8S-R6). No cluster here."""

from __future__ import annotations

from pqtk_audit import cli, discover
from pqtk_audit.discover import Endpoint


def service(name: str, kind: str, *ports: dict[str, object]) -> dict[str, object]:
    return {
        "metadata": {"name": name, "namespace": "shop"},
        "spec": {"type": kind, "ports": [*ports]},
    }


def test_each_tcp_port_of_a_load_balancer_service_is_an_endpoint() -> None:
    items = [
        service("web", "LoadBalancer", {"port": 443}, {"port": 80, "protocol": "TCP"},
                {"port": 53, "protocol": "UDP"}),
        service("inside", "ClusterIP", {"port": 443}),
    ]  # fmt: skip
    assert discover.from_services(items) == [
        Endpoint("Service", "shop", "web", "web.shop.svc:443"),
        Endpoint("Service", "shop", "web", "web.shop.svc:80"),
    ]


def test_an_ingress_with_tls_gives_one_endpoint_per_host() -> None:
    meta = {"name": "site", "namespace": "shop"}
    tls = {"tls": [{"hosts": ["a.example", "b.example"], "secretName": "x"}]}
    status = {"loadBalancer": {"ingress": [{"ip": "10.0.0.7"}]}}
    items = [
        {"metadata": meta, "spec": tls, "status": status},
        {"metadata": meta, "spec": tls, "status": {}},
        {"metadata": meta, "spec": {"rules": []}, "status": status},
    ]
    found = discover.from_ingresses(items)
    assert found[:2] == [
        Endpoint("Ingress", "shop", "site", "10.0.0.7:443", "a.example"),
        Endpoint("Ingress", "shop", "site", "10.0.0.7:443", "b.example"),
    ]
    # No address: the endpoint stays in the list, with the reason. It is never left out.
    assert [(one.target, one.reason) for one in found[2:]] == [
        ("", "the Ingress has no address in its status")
    ] * 2
    assert len(found) == 4


def test_a_gateway_gives_one_endpoint_per_tls_listener() -> None:
    listeners = [
        {"name": "web", "protocol": "HTTPS", "port": 8443, "hostname": "*.example.org"},
        {"name": "raw", "protocol": "TLS", "port": 9443},
        {"name": "plain", "protocol": "HTTP", "port": 80},
    ]
    meta = {"name": "edge", "namespace": "infra"}
    items = [
        {"metadata": meta, "spec": {"listeners": listeners},
         "status": {"addresses": [{"type": "IPAddress", "value": "fd00::5"}]}},
        {"metadata": meta, "spec": {"listeners": listeners[:1]}},
    ]  # fmt: skip
    assert discover.from_gateways(items) == [
        Endpoint("Gateway", "infra", "edge", "[fd00::5]:8443", "pqtk-audit.example.org"),
        Endpoint("Gateway", "infra", "edge", "[fd00::5]:9443"),
        Endpoint("Gateway", "infra", "edge", "", "pqtk-audit.example.org",
                 "the Gateway has no address in its status"),
    ]  # fmt: skip


def test_the_table_names_each_state() -> None:
    base = {"kind": "Service", "namespace": "n", "sni": "", "tls_version": None}
    report = {"endpoints": [
        base | {"name": "pq", "target": "pq.n.svc:443", "tls": True, "pass": True,
                "negotiated_group": "X25519MLKEM768", "group_class": "hybrid", "failures": []},
        base | {"name": "old", "target": "old.n.svc:443", "tls": True, "pass": False,
                "negotiated_group": "X25519", "group_class": "classical", "failures": ["x"]},
        base | {"name": "web", "target": "web.n.svc:80", "tls": False, "pass": False,
                "negotiated_group": None, "group_class": None, "failures": ["y"]},
        base | {"name": "gw", "target": "", "tls": False, "pass": False,
                "negotiated_group": None, "group_class": None, "failures": ["no address"]},
    ]}  # fmt: skip
    lines = cli.table(report).splitlines()
    assert lines[2].split() == [
        "Service",
        "n",
        "pq",
        "pq.n.svc:443",
        "X25519MLKEM768",
        "hybrid",
        "pass",
    ]
    assert lines[3].split()[-4:] == ["X25519", "classical", "FAIL:", "x"]
    assert lines[4].endswith("NO TLS: y")
    assert lines[5].endswith("NOT TESTED: no address")
