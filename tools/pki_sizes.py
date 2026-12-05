# ruff: noqa: E501  (the report text below has long lines)
"""Measure the size and the handshake rate of each certificate chain type (PKI-R11).

Plan pki-part-1.md, task P1.8. This is a measurement, not a pass/fail test.
For each chain the script makes a root, an issuing CA, and a leaf with `openssl`,
starts `openssl s_server`, and measures:
  - the size of the two certificates that the server sends, and of the handshake signature;
  - the number of full TLS 1.3 handshakes per second with `openssl s_time`, one client.
It writes docs/pki-sizes.md.

    uv run python tools/pki_sizes.py [--seconds 5]
"""

from __future__ import annotations

import argparse
import datetime
import re
from dataclasses import dataclass

from pqtk_harness import Harness
from pqtk_harness.harness import CERT_DIR, KeyKind, docker
from pqtk_harness.versions import REPO_ROOT

OUTPUT = REPO_ROOT / "docs" / "pki-sizes.md"
PORT = 4433
EC = KeyKind("-newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384", "-sha384")


def pq(name: str) -> KeyKind:
    return KeyKind(f"-newkey {name}", "")


# label -> (root, issuing CA, leaf)
CHAINS: dict[str, tuple[str, KeyKind, KeyKind, KeyKind]] = {
    "classical": ("ECDSA P-384 / ECDSA P-384 / ECDSA P-384", EC, EC, EC),
    "mldsa44": ("ML-DSA-87 / ML-DSA-65 / ML-DSA-44", pq("ML-DSA-87"), pq("ML-DSA-65"), pq("ML-DSA-44")),
    "mldsa65": ("ML-DSA-87 / ML-DSA-65 / ML-DSA-65", pq("ML-DSA-87"), pq("ML-DSA-65"), pq("ML-DSA-65")),
    "mldsa87": ("ML-DSA-87 / ML-DSA-87 / ML-DSA-87", pq("ML-DSA-87"), pq("ML-DSA-87"), pq("ML-DSA-87")),
    "slh128s": ("SLH-DSA-SHA2-128s / ML-DSA-65 / ML-DSA-65", pq("SLH-DSA-SHA2-128s"), pq("ML-DSA-65"), pq("ML-DSA-65")),
    "slh256s": ("SLH-DSA-SHA2-256s / ML-DSA-65 / ML-DSA-65", pq("SLH-DSA-SHA2-256s"), pq("ML-DSA-65"), pq("ML-DSA-65")),
}  # fmt: skip
# The size of a handshake signature of the leaf key, in bytes (FIPS 204, table 2;
# ECDSA P-384: two 48-byte integers in DER, 102 to 104 bytes).
SIGNATURE_BYTES = {"mldsa44": 2420, "mldsa65": 3309, "mldsa87": 4627}


@dataclass
class Row:
    label: str
    chain: str
    leaf_bytes: int
    ca_bytes: int
    signature_bytes: int
    rate: float

    @property
    def total(self) -> int:
        return self.leaf_bytes + self.ca_bytes + self.signature_bytes


def make(
    harness: Harness, name: str, root: KeyKind, issuing: KeyKind, leaf: KeyKind
) -> tuple[int, int]:
    """Make one chain. Return the DER size of the leaf and of the issuing CA certificate."""
    script = (
        "set -eu; umask 077; cd /certs; "
        f"printf 'basicConstraints=critical,CA:TRUE\\nkeyUsage=critical,keyCertSign,cRLSign\\n' "
        f"> {name}.caext; "
        f"printf 'subjectAltName=DNS:{name}\\nbasicConstraints=CA:FALSE\\n' > {name}.ext; "
        f"openssl req -x509 {root.request} -nodes -keyout {name}-root.key -out {name}-root.crt "
        "-days 3 -subj '/CN=measure root' -addext basicConstraints=critical,CA:TRUE "
        "-addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null; "
        f"openssl req -new {issuing.request} -nodes -keyout {name}-ca.key -out {name}-ca.csr "
        "-subj '/CN=measure issuing CA' 2>/dev/null; "
        f"openssl x509 -req -in {name}-ca.csr -CA {name}-root.crt -CAkey {name}-root.key "
        f"-CAcreateserial -days 2 {root.digest} -extfile {name}.caext -out {name}-ca.crt "
        "2>/dev/null; "
        f"openssl req -new {leaf.request} -nodes -keyout {name}.key -out {name}.csr "
        f"-subj /CN={name} 2>/dev/null; "
        f"openssl x509 -req -in {name}.csr -CA {name}-ca.crt -CAkey {name}-ca.key "
        f"-CAcreateserial -days 2 {issuing.digest} -extfile {name}.ext -out {name}.crt "
        "2>/dev/null; "
        f"chmod 0444 {name}*.crt; chmod 0444 {name}.key; "
        f"openssl x509 -in {name}.crt -outform DER | wc -c; "
        f"openssl x509 -in {name}-ca.crt -outform DER | wc -c"
    )
    out = docker(
        "run", "--rm", "-v", f"{harness.cert_volume}:{CERT_DIR}",
        harness.toolbox_image, "sh", "-c", script,
    ).stdout.split()  # fmt: skip
    return int(out[-2]), int(out[-1])


def measure(seconds: int) -> list[Row]:
    rows = []
    with Harness() as harness:
        for label, (chain, root, issuing, leaf) in CHAINS.items():
            name = f"m-{label}"
            leaf_bytes, ca_bytes = make(harness, name, root, issuing, leaf)
            harness.openssl_server(
                name, None, PORT, cert=name,
                extra=["-tls1_3", "-cert_chain", f"{CERT_DIR}/{name}-ca.crt"],
            )  # fmt: skip
            out = docker(
                "run", "--rm", "--network", harness.network,
                "-v", f"{harness.cert_volume}:{CERT_DIR}:ro", harness.toolbox_image,
                "openssl", "s_time", "-connect", f"{name}:{PORT}", "-new",
                "-time", str(seconds), "-CAfile", f"{CERT_DIR}/{name}-root.crt",
                check=False, timeout=seconds * 4 + 60,
            ).stdout  # fmt: skip
            found = re.search(r"([\d.]+) connections/user sec", out)
            real = re.search(r"(\d+) connections in (\d+) real seconds", out)
            rate = int(real.group(1)) / max(int(real.group(2)), 1) if real else 0.0
            if not found and not real:
                raise SystemExit(f"no s_time result for {label}:\n{out}")
            signature = SIGNATURE_BYTES.get(label, SIGNATURE_BYTES["mldsa65"])
            if label == "classical":
                signature = 103
            rows.append(Row(label, chain, leaf_bytes, ca_bytes, signature, rate))
    return rows


def render(rows: list[Row], seconds: int) -> str:
    base = rows[0]
    lines = [
        "# Certificate chain sizes and handshake rates",
        "",
        f"Plan task P1.8 (PKI-R11). `tools/pki_sizes.py` wrote this file on "
        f"{datetime.datetime.now(tz=datetime.UTC).date().isoformat()} (UTC). "
        "It is a measurement, not a pass/fail test.",
        "",
        "Each chain has a root, an issuing CA, and a leaf. A server sends the leaf "
        "certificate and the issuing CA certificate, and it signs the handshake with the leaf key.",
        "",
        "| Chain (root / issuing CA / leaf) | Leaf certificate | Issuing CA certificate | "
        "Handshake signature | Sum | Full handshakes per second |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        more = "" if row is base else f" ({row.total / base.total:.1f} times the classical chain)"
        lines.append(
            f"| {row.chain} | {row.leaf_bytes:,} bytes | {row.ca_bytes:,} bytes | "
            f"{row.signature_bytes:,} bytes | {row.total:,} bytes{more} | {row.rate:.0f} |"
        )
    lines += [
        "",
        "## How to read it",
        "",
        "- **The sum is what the certificate part adds to each full handshake.** A resumed session sends no certificate.",
        "- **The signature of the root is in the issuing CA certificate.** That is why an SLH-DSA root makes that certificate large: an `SLH-DSA-SHA2-256s` signature has 29,792 bytes, and an `SLH-DSA-SHA2-128s` signature has 7,856 bytes (FIPS 205, table 2).",
        "- **A large certificate message can fail.** Bouncy Castle refuses a handshake message of more than 32,768 bytes by default (tested, `clients/java-bc-schemes`). Old network devices can drop a long handshake.",
        "- **The handshake signature sizes** for ML-DSA come from FIPS 204, table 2. The classical value is the usual size of an ECDSA P-384 signature.",
        "",
        "## Limits of the rate",
        "",
        f"- The rate is from `openssl s_time -new` for {seconds} seconds, with one client, on one machine. Client and server share the host.",
        "- The server is `openssl s_server`, not a proxy. The numbers compare the chains with each other. They are not a capacity plan.",
        "- The key exchange is the default of OpenSSL 3.5 (`X25519MLKEM768`) in each row.",
        "- The numbers change from run to run. A difference of a few percent means nothing.",
        "- Not measured: a real network path, with packet loss or a small MTU.",
        "",
        "## How to repeat it",
        "",
        "```",
        "uv run python tools/pki_sizes.py --seconds 5",
        "```",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seconds", type=int, default=5)
    args = parser.parse_args()
    rows = measure(args.seconds)
    OUTPUT.write_text(render(rows, args.seconds))
    print(render(rows, args.seconds))


if __name__ == "__main__":
    main()
