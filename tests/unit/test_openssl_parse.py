"""Unit tests for the s_client parser. The samples are real output (OpenSSL 3.5.9, 2026-12-03)."""

from pqtk_harness.openssl import parse_s_client

HYBRID = """\
Connecting to 172.18.0.2
depth=0 CN=pqtk-test
verify error:num=18:self-signed certificate
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=pqtk-test
Hash used: SHA384
Signature type: ecdsa_secp384r1_sha384
Verification error: self-signed certificate
Negotiated TLS1.3 group: X25519MLKEM768
DONE
"""

CLASSICAL_ECDH = """\
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Verification error: self-signed certificate
Peer Temp Key: ECDH, secp384r1, 384 bits
DONE
"""

CLASSICAL_X25519 = """\
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer Temp Key: X25519, 253 bits
DONE
"""

TLS12 = """\
CONNECTION ESTABLISHED
Protocol version: TLSv1.2
Ciphersuite: ECDHE-ECDSA-AES256-GCM-SHA384
Peer Temp Key: ECDH, secp384r1, 384 bits
DONE
"""

FAILURE = """\
Connecting to 172.18.0.2
40E7B4A3FFFF0000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:\
../ssl/record/rec_layer_s3.c:916:SSL alert number 40
"""


def test_hybrid_format() -> None:
    result = parse_s_client(HYBRID)
    assert result.ok
    assert result.negotiated_group == "X25519MLKEM768"
    assert result.tls_version == "TLSv1.3"
    assert result.cipher_suite == "TLS_AES_256_GCM_SHA384"


def test_classical_ecdh_format() -> None:
    result = parse_s_client(CLASSICAL_ECDH)
    assert result.ok
    assert result.negotiated_group == "secp384r1"


def test_classical_x25519_format() -> None:
    result = parse_s_client(CLASSICAL_X25519)
    assert result.ok
    assert result.negotiated_group == "X25519"


def test_tls12_format() -> None:
    result = parse_s_client(TLS12)
    assert result.ok
    assert result.negotiated_group == "secp384r1"
    assert result.tls_version == "TLSv1.2"


def test_failure_is_not_ok_and_has_no_group() -> None:
    result = parse_s_client(FAILURE)
    assert not result.ok
    assert result.negotiated_group is None


def test_empty_output_is_not_ok() -> None:
    assert not parse_s_client("").ok


def test_finite_field_format() -> None:
    result = parse_s_client(
        "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\n"
        "Ciphersuite: TLS_AES_256_GCM_SHA384\nPeer Temp Key: DH, 2048 bits\n"
    )
    assert result.ok is True
    assert result.negotiated_group == "ffdhe2048"


def test_x448_format() -> None:
    result = parse_s_client(
        "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nPeer Temp Key: X448, 448 bits\n"
    )
    assert result.negotiated_group == "X448"
