"""Spec 08, Part 3 (plan pki-part-3.md, task P3.6): the cutover from a classical private
PKI to the PQ one, stage by stage, with the rollback of each stage (PKI-R7).

The server is `pqtk-nginx`. The PQ certificate comes from the reference CA script
(Part 2). Three kinds of client connect at each stage:
- old: it offers classical signature algorithms only;
- new: OpenSSL 3.5 with default settings, so it offers ML-DSA and classical ones;
- go: Go 1.27.4 with default settings. It cannot use an ML-DSA chain from nginx (UG-14).
The table in `docs/private-pki.md` ("The cutover plan") states what this test proves.
"""

from __future__ import annotations

import subprocess

from pqtk_harness import Container, Harness
from pqtk_harness.harness import CERT_DIR, docker
from pqtk_harness.versions import REPO_ROOT, pinned

PORT = 8443
HOST = "cut"
OLD_OFFER = "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"
CLASSICAL_ROOT, PQ_ROOT, BOTH_ROOTS = f"{HOST}-ec", HOST, f"{HOST}-both"
CLASSICAL = {"PQTK_CERT": f"/certs/{HOST}-ec.crt", "PQTK_KEY": f"/certs/{HOST}-ec.key"}
PQ = {"PQTK_CERT": f"/certs/{HOST}-tls/tls.crt", "PQTK_KEY": f"/certs/{HOST}-tls/tls.key"}
SECOND_CLASSICAL = {
    "PQTK_SECOND_CERT": CLASSICAL["PQTK_CERT"],
    "PQTK_SECOND_KEY": CLASSICAL["PQTK_KEY"],
}


class Stage:
    """One server state. A new state replaces the container, as a deploy does."""

    def __init__(self, harness: Harness, image: str, go_image: str) -> None:
        self.harness, self.image, self.go_image = harness, image, go_image
        self.server: Container | None = None

    def serve(self, env: dict[str, str]) -> None:
        if self.server is not None:
            docker("rm", "-f", "-v", self.server.name)
        self.server = self.harness.start_proxy(
            self.image, HOST, {"PQTK_BACKEND": "backend:80", **env}
        )

    def old(self, root: str) -> bool:
        return self.harness.openssl_verified_client(
            HOST, PORT, root, sigalgs=OLD_OFFER, server_name=HOST
        ).ok

    def new(self, root: str) -> bool:
        return self.harness.openssl_verified_client(HOST, PORT, root, server_name=HOST).ok

    def go(self, root: str) -> bool:
        return (
            subprocess.run(
                ["docker", "run", "--rm", "--network", self.harness.network,
                 "-v", f"{self.harness.cert_volume}:{CERT_DIR}:ro",
                 "-e", f"PQTK_URL=https://{HOST}:{PORT}",
                 "-e", f"PQTK_CA_FILE={CERT_DIR}/{root}-root.crt",
                 "-e", "PQTK_REQUEST_ID=cutover", self.go_image],
                capture_output=True, text=True, timeout=120, check=False,
            ).returncode
            == 0
        )  # fmt: skip

    def clients(self, root: str) -> tuple[bool, bool, bool]:
        """(old, new, go) with one trust file."""
        return self.old(root), self.new(root), self.go(root)


def test_the_cutover_plan_stage_by_stage(
    harness: Harness, backend: Container, nginx_image: str
) -> None:
    harness.make_pki(f"{HOST}-ec", "classical", HOST)
    issuing = harness.reference_ca(HOST)
    harness.reference_leaf(issuing, HOST)
    harness.toolbox(
        f"cat {HOST}-ec-root.crt {HOST}-root.crt > {HOST}-both-root.crt; "
        f"chmod 0444 {HOST}-both-root.crt"
    )
    go_image = "pqtk-client-go:dev"
    docker(
        "build", "-q", "-f", str(REPO_ROOT / "clients" / "go" / "Dockerfile"),
        "--build-arg", f"GOLANG_IMAGE={pinned('GOLANG_IMAGE')}",
        "-t", go_image, str(REPO_ROOT / "clients" / "go"), timeout=900,
    )  # fmt: skip
    stage = Stage(harness, nginx_image, go_image)

    # Stage 0, the start: a classical certificate, and each client trusts the classical root.
    stage.serve(CLASSICAL)
    assert stage.clients(CLASSICAL_ROOT) == (True, True, True)

    # Stage 1: each trust file gets the PQ root also. The server does not change.
    assert stage.clients(BOTH_ROOTS) == (True, True, True)
    # Rollback of stage 1: the old trust file works as before.
    assert stage.clients(CLASSICAL_ROOT) == (True, True, True)

    # Stage 2: the server gets the PQ certificate; the classical one is the second.
    stage.serve(PQ | SECOND_CLASSICAL)
    assert stage.clients(BOTH_ROOTS) == (True, True, True)
    # Why stage 1 must be complete first: nginx gives the ML-DSA chain to a client that
    # offers both kinds. Such a client with the old trust file fails now.
    assert stage.clients(CLASSICAL_ROOT) == (True, False, True)
    # Rollback of stage 2: the classical certificate only. Each trust file works.
    stage.serve(CLASSICAL)
    assert stage.clients(BOTH_ROOTS) == (True, True, True)
    assert stage.clients(CLASSICAL_ROOT) == (True, True, True)

    # Stage 3: measure. The log names the certificate of each connection.
    stage.serve(PQ | SECOND_CLASSICAL)
    assert stage.server is not None
    harness.curl(f"https://{HOST}:{PORT}/old", "--sigalgs", "ecdsa_secp384r1_sha384")
    harness.curl(f"https://{HOST}:{PORT}/new")
    assert stage.server.log_line_for("/old")["tls_cert_sig"] == "ecdsa-with-SHA384"
    assert stage.server.log_line_for("/new")["tls_cert_sig"] == "ML-DSA-65"

    # Stage 4: the PQ certificate only. Do it when the log shows no classical connection.
    stage.serve(PQ)
    # The old client fails, and so does Go 1.27.4 against nginx (UG-14).
    assert stage.clients(BOTH_ROOTS) == (False, True, False)
    # Rollback of stage 4: both certificates again. Each client connects.
    stage.serve(PQ | SECOND_CLASSICAL)
    assert stage.clients(BOTH_ROOTS) == (True, True, True)

    # Stage 5: the classical root leaves each trust file. The server has the PQ certificate only.
    stage.serve(PQ)
    assert stage.new(PQ_ROOT)
    assert not stage.new(CLASSICAL_ROOT)
    # Rollback of stage 5: the trust file with both roots.
    assert stage.new(BOTH_ROOTS)
