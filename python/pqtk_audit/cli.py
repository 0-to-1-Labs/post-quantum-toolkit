"""`pqtk-audit`: list the TLS endpoints of the cluster, probe each one, print the report.

It runs in a pod. It reads the API with the token of its service account (`get` and
`list` only), and it runs `pqtk-probe` for each handshake. It writes nothing to the cluster.
The exit code is 0 only when each endpoint passes the profile.
"""

from __future__ import annotations

import argparse
import json
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import asdict
from pathlib import Path
from typing import Any

from pqtk_audit import discover
from pqtk_audit.discover import Endpoint

ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
API = "https://kubernetes.default.svc"
KINDS = {
    "Service": "/api/v1/services",
    "Ingress": "/apis/networking.k8s.io/v1/ingresses",
    "Gateway": "/apis/gateway.networking.k8s.io/v1/gateways",
}
SCHEMA = 1


class ApiError(Exception):
    pass


def list_kind(path: str) -> list[dict[str, Any]] | None:
    """All objects of one kind in all namespaces. None when the cluster has no such kind."""
    try:
        context = ssl.create_default_context(cafile=str(ACCOUNT / "ca.crt"))
        token = (ACCOUNT / "token").read_text().strip()
    except OSError as error:
        raise ApiError(f"no service account token in this pod: {error}") from error
    items: list[dict[str, Any]] = []
    more = ""
    while True:
        url = f"{API}{path}?limit=500" + (f"&continue={more}" if more else "")
        request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})  # noqa: S310
        try:
            with urllib.request.urlopen(request, context=context, timeout=30) as answer:  # noqa: S310
                page = json.load(answer)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            raise ApiError(f"GET {path}: HTTP {error.code} {error.reason}") from error
        except OSError as error:
            raise ApiError(f"GET {path}: {error}") from error
        items.extend(page.get("items", []))
        more = page.get("metadata", {}).get("continue", "")
        if not more:
            return items


def probe(*args: str) -> dict[str, Any]:
    run = subprocess.run(
        ["pqtk-probe", *args, "--json"],
        capture_output=True, text=True, check=False, timeout=180,
    )  # fmt: skip
    try:
        result: dict[str, Any] = json.loads(run.stdout)
    except json.JSONDecodeError:
        result = {"error": (run.stderr or run.stdout).strip()[:300] or "the probe gave no result"}
    return result


def audit_one(endpoint: Endpoint, profile: str, timeout: int) -> dict[str, Any]:
    row: dict[str, Any] = asdict(endpoint) | {
        "tls": False, "negotiated_group": None, "group_class": None, "tls_version": None,
        "pass": False, "failures": [],
    }  # fmt: skip
    if not endpoint.target:
        row["failures"] = [endpoint.reason]
        return row
    sni = ["--sni", endpoint.sni] if endpoint.sni else []
    shake = probe("tls", endpoint.target, "--timeout", str(timeout), *sni)
    if not shake.get("ok"):
        row["failures"] = [str(shake.get("error") or shake.get("alert") or "no TLS handshake")]
        # One more handshake decides whether a TLS server is there at all.
        check = probe(
            "check", endpoint.target, "--profile", "compat", "--timeout", str(timeout), *sni
        )
        row["tls"] = any(one.get("ok") or one.get("alert") for one in check.get("handshakes", []))
        return row
    row |= {key: shake.get(key) for key in ("negotiated_group", "group_class", "tls_version")}
    row["tls"] = True
    check = probe("check", endpoint.target, "--profile", profile, "--timeout", str(timeout), *sni)
    row["pass"] = bool(check.get("pass"))
    row["failures"] = [str(item) for item in check.get("failures", [])]
    if check.get("error"):
        row["failures"].append(str(check["error"]))
    return row


def table(report: dict[str, Any]) -> str:
    head = ("kind", "namespace", "name", "endpoint", "group", "class", "result")
    rows = [head]
    for row in report["endpoints"]:
        if row["pass"]:
            result = "pass"
        elif not row["target"]:
            result = "NOT TESTED: " + row["failures"][0]
        elif not row["tls"]:
            result = "NO TLS: " + row["failures"][0]
        else:
            result = "FAIL: " + "; ".join(row["failures"])
        target = row["target"] + (f" ({row['sni']})" if row["sni"] else "")
        group, group_class = row["negotiated_group"] or "-", row["group_class"] or "-"
        rows.append(
            (row["kind"], row["namespace"], row["name"], target or "-", group, group_class, result)
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(head) - 1)]
    lines = []
    for row in rows:
        cells = [cell.ljust(width) for cell, width in zip(row, widths, strict=False)]
        lines.append("  ".join([*cells, row[-1]]).rstrip())
    lines.insert(1, "  ".join("-" * width for width in [*widths, 6]))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqtk-audit", description=__doc__)
    parser.add_argument(
        "--profile", default="pq-required", choices=["pq-required", "compat", "cnsa"]
    )
    parser.add_argument("--timeout", type=int, default=10, help="seconds per handshake")
    parser.add_argument("--cluster-domain", default="svc", help="the DNS suffix of a Service")
    parser.add_argument("--format", default="both", choices=["table", "json", "both"])
    args = parser.parse_args(argv)

    endpoints: list[Endpoint] = []
    missing = []
    try:
        for kind, path in KINDS.items():
            items = list_kind(path)
            if items is None:
                missing.append(kind)
            elif kind == "Service":
                endpoints += discover.from_services(items, args.cluster_domain)
            elif kind == "Ingress":
                endpoints += discover.from_ingresses(items)
            else:
                endpoints += discover.from_gateways(items)
    except ApiError as error:
        # Fail closed: with no complete list, the audit gives no result at all.
        print(f"pqtk-audit: cannot list the endpoints: {error}", file=sys.stderr)
        return 2

    rows = [audit_one(endpoint, args.profile, args.timeout) for endpoint in endpoints]
    report = {
        "schema": SCHEMA,
        "profile": args.profile,
        "kinds_not_in_cluster": missing,
        "endpoints": rows,
        "passed": sum(1 for row in rows if row["pass"]),
        "not_passed": sum(1 for row in rows if not row["pass"]),
        "limit": "The audit sees an Ingress, a Gateway, and a Service of the type LoadBalancer."
        " It does not see a TLS listener behind another kind of object, and it tests from"
        " inside the cluster: a load balancer outside the cluster is not in the path.",
    }
    if args.format in ("table", "both"):
        print(table(report))
        print(f"\n{report['passed']} passed, {report['not_passed']} not passed"
              f" (profile {args.profile}). {report['limit']}")  # fmt: skip
        for kind in missing:
            print(f"The cluster has no {kind} kind.")
    if args.format in ("json", "both"):
        print(json.dumps(report, separators=(",", ":")))
    return 0 if rows and not report["not_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
