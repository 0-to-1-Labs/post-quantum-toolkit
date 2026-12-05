"""M2.6: the published schema of the probe output (PRB-R5)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from jsonschema import ValidationError

from pqtk_harness.schema import PROBE_SCHEMA, validate_probe_result


def tls_result() -> dict[str, Any]:
    return {
        "schema": 1,
        "target": "example.com:443",
        "protocol": "tls",
        "mode": "default",
        "ok": True,
        "tls_version": "1.3",
        "negotiated_group": "X25519MLKEM768",
        "group_class": "hybrid",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "hello_retry": False,
        "alert": None,
        "offered_groups": ["X25519MLKEM768", "secp384r1"],
        "offered_ciphers": ["TLS_AES_256_GCM_SHA384"],
        "cert_signature_algorithm": "ecdsa-with-SHA384",
        "cert_signature_class": "classical",
        "cert_key_algorithm": "ECDSA P-384",
        "cert_key_bits": 384,
        "cert_key_class": "classical",
        "cert_strength": "classical",
        "cert_chain": [
            {
                "signature_algorithm": "ecdsa-with-SHA384",
                "signature_class": "classical",
                "key_algorithm": "ECDSA P-384",
                "key_bits": 384,
                "key_class": "classical",
            }
        ],
        "cert_chain_signature_class": "classical",
        "key_share": None,
        "preference": {
            "server_prefers_hybrid": True,
            "classical_groups": [],
            "error": None,
            "handshakes": [],
        },
        "error": None,
        "duration_ms": 41,
    }


def check_result() -> dict[str, Any]:
    return {
        "schema": 1,
        "target": "example.com:443",
        "protocol": "tls",
        "profile": "compat",
        "pass": True,
        "failures": [],
        "findings": [],
        "error": None,
        "accepts_aes128": False,
        "not_tested": ["secp521r1"],
        "note": None,
        "cross_check": None,
        "handshakes": [tls_result()],
    }


def test_the_schema_has_a_version_field() -> None:
    schema = json.loads(PROBE_SCHEMA.read_text())
    for name in ("tls", "check"):
        assert schema["$defs"][name]["properties"]["schema"]["const"] == 1


def test_good_results_pass() -> None:
    validate_probe_result(tls_result())
    validate_probe_result(check_result())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema", 2),
        ("group_class", "quantum-safe"),
        ("tls_version", "1.1"),
        ("mode", "fast"),
        ("ok", "yes"),
        ("cert_key_class", "hybrid"),
        ("cert_strength", "strong"),
    ],
)
def test_a_wrong_value_fails(field: str, value: object) -> None:
    result = tls_result()
    result[field] = value
    with pytest.raises(ValidationError):
        validate_probe_result(result)


def test_a_missing_field_fails() -> None:
    result = tls_result()
    del result["negotiated_group"]
    with pytest.raises(ValidationError):
        validate_probe_result(result)
    check = check_result()
    del check["not_tested"]
    with pytest.raises(ValidationError):
        validate_probe_result(check)


def test_an_unknown_field_fails() -> None:
    result = tls_result()
    result["quantum_safe"] = True
    with pytest.raises(ValidationError):
        validate_probe_result(result)
