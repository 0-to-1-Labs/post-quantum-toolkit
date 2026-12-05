"""Spec 08, Part 2 (plan pki-part-2.md): the reference CA script `pki/pqtk-ca.sh`.

The script runs in a container with OpenSSL 3.5. Each proof is a real handshake:
a proxy image serves a certificate of the script, and a client that trusts the root
only connects. The fail-closed cases assert the exit code and the reason.
"""

from __future__ import annotations

import datetime
import os
import re
from collections.abc import Callable, Iterator

import pytest

from pqtk_harness import Container, Harness, pki_matrix
from pqtk_harness.harness import CA_PASSFILE as PASSFILE
from pqtk_harness.harness import SERVER_UID, docker
from pqtk_harness.images import IMAGES, ImageSpec
from pqtk_harness.pki_matrix import Entry
from pqtk_harness.versions import pinned

PORT = 8443
STATUS = re.compile(r"self-test PASS: (?P<version>[^,]+), (?P<lib>.+?), profile ")


@pytest.fixture(scope="module")
def results() -> Iterator[list[Entry]]:
    """The matrix entries of this run. They go into the file only on request."""
    found: list[Entry] = []
    yield found
    if os.environ.get(pki_matrix.WRITE_ENV) == "1" and found:
        pki_matrix.write(found)


def chain_algorithms(harness: Harness, host: str) -> list[str]:
    sent = harness.probe("tls", f"{host}:{PORT}", "--json").json["cert_chain"]
    return [cert["signature_algorithm"] for cert in sent]


@pytest.mark.parametrize("spec", IMAGES, ids=lambda spec: spec.id)
def test_each_image_serves_a_leaf_of_the_reference_ca(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    spec: ImageSpec,
) -> None:
    """PKI-R3, PKI-R17, and Validation 1 and 2 of spec 08."""
    host = f"ca-{spec.id}"
    issuing = harness.reference_ca(host)
    harness.reference_ca(f"other-{spec.id}")
    harness.start_proxy(build_image(spec), host, harness.reference_leaf(issuing, host))

    # A client that trusts the root only.
    good = harness.openssl_verified_client(host, PORT, host, server_name=host)
    assert good.ok
    assert "mldsa65" in good.raw
    # A client that trusts another root fails.
    assert not harness.openssl_verified_client(host, PORT, f"other-{spec.id}", server_name=host).ok
    # A second, independent client: the probe (rustls).
    args = ["tls", f"{host}:{PORT}", "--json", "--verify-cert", "--ca-file"]
    assert harness.probe(*args, f"/certs/{host}-root.crt", certs=True).json["ok"] is True
    assert harness.probe(*args, f"/certs/other-{spec.id}-root.crt", certs=True).json["ok"] is False
    assert chain_algorithms(harness, host) == ["ML-DSA-65", "ML-DSA-87"]
    # PKI-R17: the default key form is seed-only. That file is small.
    assert int(harness.toolbox(f"wc -c < {host}-tls/tls.key").stdout) < 200


def test_the_leaf_has_the_documented_extensions_and_lifetime(harness: Harness) -> None:
    """PKI-R4: 7 days by default. A longer lifetime gives a limit line."""
    issuing = harness.reference_ca("ext")
    harness.ca("issue", "--dir", issuing, "--dns", "a.test", "--dns", "*.b.test", "--out", "ext-a")
    text = harness.toolbox("openssl x509 -in ext-a/leaf.crt -noout -text").stdout
    assert "DNS:a.test, DNS:*.b.test" in text
    assert "CA:FALSE" in text
    assert "TLS Web Server Authentication, TLS Web Client Authentication" in text
    assert (
        harness.toolbox(
            "openssl x509 -in ext-a/leaf.crt -noout -checkend 604900", check=False
        ).returncode
        == 1
    )
    assert (
        harness.toolbox("openssl x509 -in ext-a/leaf.crt -noout -checkend 600000").returncode == 0
    )
    long = harness.ca(
        "issue", "--dir", issuing, "--dns", "c.test", "--out", "ext-c", "--days", "30"
    )
    assert "limit: a leaf lifetime of 30 days is above 7 days" in long.stdout
    # The other key form is an option.
    harness.ca(
        "issue", "--dir", issuing, "--dns", "d.test", "--out", "ext-d", "--key-form", "openssl"
    )
    assert int(harness.toolbox("wc -c < ext-d/tls.key").stdout) > 1000


def test_key_files_are_private_and_no_output_holds_a_key(harness: Harness) -> None:
    """PKI-R20 and PKI-R22."""
    harness.toolbox(f"echo 'a test passphrase, made per run' > {PASSFILE}")
    outputs = [
        harness.ca("init-root", "--dir", "perm-root", "--passfile", PASSFILE).stdout,
        harness.ca("init-issuing", "--dir", "perm-ca").stdout,
        harness.ca(
            "sign-issuing", "--dir", "perm-root", "--csr", "perm-ca/ca.csr",
            "--out", "perm-ca.crt", "--passfile", PASSFILE,
        ).stdout,
        harness.ca(
            "install-issuing", "--dir", "perm-ca", "--cert", "perm-ca.crt",
            "--root", "perm-root/ca.crt",
        ).stdout,
        harness.ca("issue", "--dir", "perm-ca", "--dns", "p.test", "--out", "perm-leaf").stdout,
    ]  # fmt: skip
    assert "PRIVATE KEY" not in "".join(outputs)
    modes = harness.toolbox(
        "stat -c '%a %n' perm-root/ca.key perm-ca/ca.key perm-leaf/tls.key perm-root perm-ca"
    ).stdout.split("\n")
    assert modes[:3] == ["400 perm-root/ca.key", "400 perm-ca/ca.key", "400 perm-leaf/tls.key"]
    assert modes[3:5] == ["700 perm-root", "700 perm-ca"]
    head = harness.toolbox("head -n 1 perm-root/ca.key").stdout.strip()
    assert head == "-----BEGIN ENCRYPTED PRIVATE KEY-----"
    # A wrong passphrase cannot sign.
    harness.toolbox("echo wrong > wrong.txt")
    bad = harness.ca(
        "sign-issuing", "--dir", "perm-root", "--csr", "perm-ca/ca.csr",
        "--out", "perm-bad.crt", "--passfile", "wrong.txt", check=False,
    )  # fmt: skip
    assert bad.returncode == 1
    assert harness.toolbox("test -e perm-bad.crt", check=False).returncode == 1


FAILURES = {
    "no passphrase choice": (["init-root", "--dir", "f-new"], "give --passfile FILE"),
    "a passphrase file that does not exist": (
        ["init-root", "--dir", "f-new", "--passfile", "none.txt"],
        "no file none.txt",
    ),
    "both passphrase choices": (
        ["init-root", "--dir", "f-new", "--passfile", PASSFILE, "--no-passphrase"],
        "not both",
    ),
    "a classical root": (
        ["init-root", "--dir", "f-new", "--no-passphrase", "--algorithm", "RSA"],
        "is not in the list",
    ),
    "an SLH-DSA issuing CA": (
        ["init-issuing", "--dir", "f-new", "--algorithm", "SLH-DSA-SHA2-128s"],
        "is not in the list",
    ),
    "cnsa with ML-DSA-65": (
        ["init-issuing", "--dir", "f-new", "--profile", "cnsa", "--algorithm", "ML-DSA-65"],
        "the profile cnsa permits ML-DSA-87 only",
    ),
    "an existing directory": (
        ["init-root", "--dir", "f-ca", "--no-passphrase"],
        "exists already",
    ),
    "a DNS name with a shell character": (
        ["issue", "--dir", "f-ca", "--dns", "a.test;id", "--out", "f-new"],
        "is not permitted",
    ),
    "a DNS name with a config character": (
        ["issue", "--dir", "f-ca", "--dns", "a.test,IP:10.0.0.1", "--out", "f-new"],
        "is not permitted",
    ),
    "an unknown key form": (
        ["issue", "--dir", "f-ca", "--dns", "a.test", "--out", "f-new", "--key-form", "pem"],
        "is not known",
    ),
    "an unknown option": (["issue", "--dir", "f-ca", "--force"], "is not known"),
    "zero days": (
        ["issue", "--dir", "f-ca", "--dns", "a.test", "--out", "f-new", "--days", "0"],
        "--days must be a whole number above zero",
    ),
}


def test_the_script_fails_closed(harness: Harness) -> None:
    """PKI-R19. Each case: exit code 1, one reason, and no new target."""
    harness.reference_ca("f")
    for name, (args, reason) in FAILURES.items():
        result = harness.ca(*args, check=False)
        assert result.returncode == 1, name
        assert reason in result.stdout, (name, result.stdout)
        assert harness.toolbox("test -e f-new", check=False).returncode == 1, name


def test_the_script_refuses_an_old_openssl(harness: Harness) -> None:
    """PKI-R19: OpenSSL 1.1.1 has no ML-DSA."""
    result = harness.ca(
        "init-root", "--dir", "old", "--no-passphrase",
        image=pinned("OPENSSL_111_IMAGE"), check=False,
    )  # fmt: skip
    assert result.returncode == 1
    assert "OpenSSL 3.5 or later is necessary" in result.stdout
    assert harness.toolbox("test -e old", check=False).returncode == 1


def test_install_issuing_refuses_a_certificate_that_does_not_fit(harness: Harness) -> None:
    """PKI-R23."""
    harness.reference_ca("one")
    harness.reference_ca("two")
    harness.ca("init-issuing", "--dir", "three-ca")
    # A certificate of another key.
    other_key = harness.ca(
        "install-issuing", "--dir", "three-ca", "--cert", "one-ca-ml.crt",
        "--root", "one-rootdir/ca.crt", check=False,
    )  # fmt: skip
    assert other_key.returncode == 1
    assert "is not a certificate of the key" in other_key.stdout
    # The right key, the wrong root.
    harness.ca(
        "sign-issuing", "--dir", "one-rootdir", "--csr", "three-ca/ca.csr",
        "--out", "three.crt", "--passfile", PASSFILE,
    )  # fmt: skip
    wrong_root = harness.ca(
        "install-issuing", "--dir", "three-ca", "--cert", "three.crt",
        "--root", "two-rootdir/ca.crt", check=False,
    )  # fmt: skip
    assert wrong_root.returncode == 1
    assert "does not verify against" in wrong_root.stdout
    assert harness.toolbox("test -e three-ca/chain.crt", check=False).returncode == 1
    # No certificate yet, so no leaf.
    early = harness.ca("issue", "--dir", "three-ca", "--dns", "a.test", "--out", "x", check=False)
    assert early.returncode == 1
    assert "Run install-issuing first" in early.stdout


def test_the_cnsa_option_uses_ml_dsa_87_at_each_level(
    harness: Harness, backend: Container, nginx_image: str
) -> None:
    """PKI-R12."""
    host = "ca-cnsa"
    issuing = harness.reference_ca(host, cnsa=True)
    env = harness.reference_leaf(issuing, host, "--profile", "cnsa") | {"PQTK_PROFILE": "cnsa"}
    harness.start_proxy(nginx_image, host, env)
    assert chain_algorithms(harness, host) == ["ML-DSA-87", "ML-DSA-87"]
    root = harness.toolbox(f"openssl x509 -in {host}-root.crt -noout -text").stdout
    assert "Signature Algorithm: ML-DSA-87" in root
    good = harness.openssl_verified_client(
        host, PORT, host, server_name=host, groups="SecP384r1MLKEM1024"
    )
    assert good.ok
    assert "mldsa87" in good.raw


@pytest.mark.parametrize("spec", IMAGES, ids=lambda spec: spec.id)
def test_each_image_serves_the_cross_signed_form_with_an_slh_dsa_root(
    harness: Harness,
    backend: Container,
    build_image: Callable[[ImageSpec], str],
    results: list[Entry],
    spec: ImageSpec,
) -> None:
    """PKI-R13 with the default parameter set of the option, SLH-DSA-SHA2-128s.
    Open question 7 of spec 08: each proxy as the server."""
    host = f"cross-{spec.id}"
    issuing = harness.reference_ca(host, slh="SLH-DSA-SHA2-128s")
    proxy = harness.start_proxy(build_image(spec), host, harness.reference_leaf(issuing, host))
    # The server sends the certificate with the SLH-DSA signature first.
    assert chain_algorithms(harness, host) == ["ML-DSA-65", "SLH-DSA-SHA2-128s", "ML-DSA-87"]
    # An OpenSSL client that trusts the SLH-DSA root.
    assert harness.openssl_verified_client(host, PORT, f"{host}-slh", server_name=host).ok
    # A rustls client that trusts the ML-DSA root.
    args = ["tls", f"{host}:{PORT}", "--json", "--verify-cert", "--ca-file"]
    assert harness.probe(*args, f"/certs/{host}-root.crt", certs=True).json["ok"] is True
    # The limit of the order: an OpenSSL client with the ML-DSA root only fails.
    assert not harness.openssl_verified_client(host, PORT, host, server_name=host).ok
    # With both roots (the file `roots.crt` of the script), the OpenSSL client passes.
    assert harness.openssl_verified_client(host, PORT, f"{host}-both", server_name=host).ok
    status = STATUS.search(proxy.stderr())
    assert status, proxy.stderr()
    results.append(
        Entry(
            role="server",
            name=spec.name,
            version=status["version"].removeprefix("nginx/"),
            tls_lib=status["lib"],
            chain="cross-signed",
            result="pass",
            error="",
            tested=datetime.datetime.now(tz=datetime.UTC).date(),
        )
    )


def test_a_new_certificate_is_served_after_a_reload(
    harness: Harness, backend: Container, nginx_image: str
) -> None:
    """PKI-R4: renewal is `issue` again, the new files in place, and a reload."""
    host = "ca-renew"
    issuing = harness.reference_ca(host)
    container = harness.start_proxy(nginx_image, host, harness.reference_leaf(issuing, host))
    before = harness.served_cert_fingerprint(host, PORT)
    harness.ca("issue", "--dir", issuing, "--dns", host, "--out", f"{host}-next")
    harness.toolbox(
        f"chown -R {SERVER_UID}:{SERVER_UID} {host}-next && "
        f"mv {host}-tls {host}-old && mv {host}-next {host}-tls"
    )
    docker("kill", "-s", "HUP", container.name)
    container.wait_for_stderr("self-test PASS after the reload")
    assert harness.served_cert_fingerprint(host, PORT) != before
    assert harness.openssl_verified_client(host, PORT, host, server_name=host).ok


def test_a_revoked_leaf_fails_a_check_with_the_crl(harness: Harness) -> None:
    """PKI-R9."""
    issuing = harness.reference_ca("rev")
    harness.ca("issue", "--dir", issuing, "--dns", "a.test", "--out", "rev-a")
    harness.ca("issue", "--dir", issuing, "--dns", "b.test", "--out", "rev-b")
    harness.ca("revoke", "--dir", issuing, "--cert", "rev-a/leaf.crt")
    harness.ca("crl", "--dir", issuing, "--out", "rev.crl")
    check = (
        "openssl verify -crl_check -CAfile rev-root.crt -untrusted rev-ca/chain.crt "
        "-CRLfile rev.crl "
    )
    revoked = harness.toolbox(check + "rev-a/leaf.crt", check=False)
    assert revoked.returncode != 0
    assert "certificate revoked" in revoked.stdout
    assert harness.toolbox(check + "rev-b/leaf.crt").returncode == 0
    crl = harness.toolbox("openssl crl -in rev.crl -noout -text").stdout
    assert "Signature Algorithm: ML-DSA-65" in crl
    # The root can revoke the issuing CA, with its passphrase.
    harness.ca("revoke", "--dir", "rev-rootdir", "--cert", "rev-ca-ml.crt", "--passfile", PASSFILE)
    harness.ca("crl", "--dir", "rev-rootdir", "--out", "rev-root.crl", "--passfile", PASSFILE)
    root_crl = harness.toolbox("openssl crl -in rev-root.crl -noout -text").stdout
    assert "Signature Algorithm: ML-DSA-87" in root_crl
    assert "Revoked Certificates:" in root_crl
