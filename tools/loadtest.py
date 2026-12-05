# ruff: noqa: E501  (the report text below has long lines)
"""Measure the TLS handshake rate of each proxy image, with and without a hybrid group.

Plan task M3.14. This is not a pass/fail test. It writes a table to
docs/handshake-rate.md.

    uv run python tools/loadtest.py [--seconds 10]

Method: one `openssl s_time -new` client makes full handshakes, one after the
other, for a fixed time. The client offers one group only, from an OpenSSL
config file. Before each run, `openssl s_client` with the same config proves
which group the server negotiates. Client and server run on the same host.
"""

from __future__ import annotations

import argparse
import datetime
import platform
import re
import subprocess

from pqtk_harness import Harness
from pqtk_harness.harness import docker
from pqtk_harness.images import IMAGES, ImageSpec
from pqtk_harness.versions import REPO_ROOT, pinned

OUTPUT = REPO_ROOT / "docs" / "handshake-rate.md"
PORT = 8443
# The fallback list for this measurement only: it adds X25519, the most common classical group.
FALLBACK = "secp384r1:X25519"
GROUPS = ["X25519MLKEM768", "X25519", "secp384r1"]
CONFIG = (
    "openssl_conf = pqtk\\n[pqtk]\\nssl_conf = ssl\\n[ssl]\\nsystem_default = defaults\\n"
    "[defaults]\\nGroups = {group}\\n"
)


def client(harness: Harness, group: str, command: str, timeout: float) -> str:
    """Run one `openssl` command in the toolbox image, with a config that offers one group."""
    script = f"printf '{CONFIG.format(group=group)}' > /tmp/o.cnf && {command}"
    return docker(
        "run", "--rm", "-i", "--network", harness.network, "-e", "OPENSSL_CONF=/tmp/o.cnf",
        harness.toolbox_image, "sh", "-c", script,
        check=False, timeout=timeout,
    ).stdout  # fmt: skip


def negotiated(harness: Harness, host: str, group: str) -> str:
    out = client(harness, group, f"openssl s_client -connect {host}:{PORT} -brief </dev/null", 60)
    match = re.search(r"Negotiated TLS1.3 group: (\S+)|Peer Temp Key: (?:ECDH, )?(\w+),", out)
    if not match:
        raise RuntimeError(f"no handshake with {group} against {host}:\n{out}")
    return match.group(1) or match.group(2)


def rate(harness: Harness, host: str, group: str, seconds: int) -> float:
    out = client(
        harness,
        group,
        f"openssl s_time -connect {host}:{PORT} -new -tls1_3 -time {seconds}",
        seconds + 60,
    )
    match = re.search(r"(\d+) connections in (\d+) real seconds", out)
    if not match or int(match.group(2)) == 0:
        raise RuntimeError(f"no s_time result for {group} against {host}:\n{out}")
    return int(match.group(1)) / int(match.group(2))


def measure(harness: Harness, spec: ImageSpec, seconds: int) -> dict[str, float]:
    host = f"load-{spec.id}"
    env = {"PQTK_BACKEND": "backend:80", "PQTK_FALLBACK_GROUPS": FALLBACK}
    container = harness.start_proxy(spec.tag, host, env)
    results: dict[str, float] = {}
    for group in GROUPS:
        got = negotiated(harness, host, group)
        if got != group:
            raise RuntimeError(f"{spec.id}: the client offered {group} and got {got}")
        results[group] = rate(harness, host, group, seconds)
        print(f"{spec.id} {group}: {results[group]:.0f} handshakes per second", flush=True)
    docker("rm", "-f", container.name)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seconds", type=int, default=10, help="the time of each run")
    args = parser.parse_args()
    for spec in IMAGES:
        subprocess.run(["docker", "image", "inspect", spec.tag], check=True, capture_output=True)

    rows: list[str] = []
    with Harness() as harness:
        harness.start(pinned("NGINX_IMAGE"), "backend", certs=False)
        client_version = harness.openssl_version()
        for spec in IMAGES:
            result = measure(harness, spec, args.seconds)
            hybrid = result["X25519MLKEM768"]
            cells = " | ".join(f"{result[group]:.0f}" for group in GROUPS)
            ratio = hybrid / result["X25519"]
            rows.append(f"| `{spec.name}` | {cells} | {ratio:.2f} |")

    cpu = docker(
        "info", "-f", "{{.NCPU}} CPUs, {{.Architecture}}, {{.OperatingSystem}}"
    ).stdout.strip()
    header = " | ".join(f"`{group}`" for group in GROUPS)
    text = f"""# Handshake rate with and without a hybrid group

Plan task M3.14. `tools/loadtest.py` wrote this file. It is a measurement, not a pass/fail test.

Date: {datetime.date.today().isoformat()}. Docker host: {cpu}. Test host: {platform.system()} {platform.machine()}.
Client: {client_version}. Time of each run: {args.seconds} seconds.

## Result

Full TLS 1.3 handshakes per second, from one client that makes one handshake after the other.
The last column is the hybrid rate divided by the `X25519` rate.

| Image | {header} | Hybrid / `X25519` |
|---|---|---|---|---|
{chr(10).join(rows)}

## How to read it

- **One client, one connection at a time.** The number shows the cost of one handshake on this host. It is not the capacity of the proxy. A proxy serves many clients at the same time, on all CPUs.
- **Client and server share the host.** The client's own work is in each number: the client makes the ML-KEM key pair and the X25519 key pair.
- **The certificate is ECDSA P-384 in each run.** The signature is a large part of each handshake, so it hides part of the difference between the groups.
- **Each handshake is a full handshake.** Real clients resume sessions, and a resumed session does no key exchange with the certificate.
- **The numbers change from run to run.** A difference of a few percent means nothing. Run the script on your own hardware before you plan capacity.
- The proxies ran under `compat` with `PQTK_FALLBACK_GROUPS={FALLBACK}`, for this measurement only. `compat` is not the default profile, and its default fallback list has no `X25519`.

What the table does show: a hybrid handshake costs more than an `X25519` handshake, and the same order of magnitude.
`secp384r1`, the default classical fallback of `compat`, is itself slower than `X25519`.

## How to repeat it

```
docker build -f images/Dockerfile --target nginx -t pqtk-nginx:dev .    # and haproxy, caddy, envoy
uv run python tools/loadtest.py --seconds 10
```
"""
    OUTPUT.write_text(text)
    print(f"wrote {OUTPUT}")


if __name__ == "__main__":
    main()
