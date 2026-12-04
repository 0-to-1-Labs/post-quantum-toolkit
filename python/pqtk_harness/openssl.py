"""Parses ``openssl s_client -brief`` output.

The output has two formats for the negotiated group (specs/00-context.md 4.2.3):

- hybrid and PQ groups: ``Negotiated TLS1.3 group: X25519MLKEM768``
- classical groups:     ``Peer Temp Key: ECDH, secp384r1, 384 bits``
                        ``Peer Temp Key: X25519, 253 bits``

A parser that reads only the first format reports a classical handshake as "no result".
"""

import re
from dataclasses import dataclass

_NEGOTIATED = re.compile(r"^Negotiated TLS1\.3 group: (\S+)\s*$", re.MULTILINE)
_TEMP_KEY = re.compile(r"^Peer Temp Key: (.+?)\s*$", re.MULTILINE)
_PROTOCOL = re.compile(r"^Protocol version: (\S+)\s*$", re.MULTILINE)
_CIPHER = re.compile(r"^Ciphersuite: (\S+)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class SClientResult:
    """What one ``openssl s_client`` run showed."""

    ok: bool
    negotiated_group: str | None
    tls_version: str | None
    cipher_suite: str | None
    raw: str


def _group_from_temp_key(value: str) -> str:
    # "ECDH, secp384r1, 384 bits" -> "secp384r1";  "X25519, 253 bits" -> "X25519"
    # "DH, 2048 bits" -> "ffdhe2048": OpenSSL names a finite-field group by its size only.
    parts = [part.strip() for part in value.split(",")]
    if parts[0] == "ECDH" and len(parts) >= 3:
        return parts[1]
    if parts[0] == "DH" and len(parts) == 2:
        return "ffdhe" + parts[1].removesuffix(" bits")
    return parts[0]


def parse_s_client(output: str) -> SClientResult:
    """Read the negotiated group, the protocol, and the cipher suite.

    ``ok`` is true only when the handshake completed: the output has a protocol
    line and a group line. A handshake failure gives ``ok`` false and no group.
    """
    protocol = _PROTOCOL.search(output)
    cipher = _CIPHER.search(output)
    group: str | None = None
    negotiated = _NEGOTIATED.search(output)
    temp_key = _TEMP_KEY.search(output)
    if negotiated:
        group = negotiated.group(1)
    elif temp_key:
        group = _group_from_temp_key(temp_key.group(1))
    return SClientResult(
        ok=protocol is not None and group is not None,
        negotiated_group=group if protocol is not None else None,
        tls_version=protocol.group(1) if protocol else None,
        cipher_suite=cipher.group(1) if cipher else None,
        raw=output,
    )
