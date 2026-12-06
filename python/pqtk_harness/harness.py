"""Starts containers on a private network with a per-run certificate.

Every group assertion uses two independent clients: the probe (rustls) and
``openssl s_client`` from a pinned OpenSSL 3.5 container. Both make a real handshake.

The harness calls ``docker`` with argument lists. It uses no shell on the host.
Test keys are made per run, in a Docker volume. None are in the repository.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from pqtk_harness import names
from pqtk_harness.openssl import SClientResult, parse_s_client
from pqtk_harness.schema import validate_access_log, validate_probe_result
from pqtk_harness.versions import REPO_ROOT, pinned

CERT_DIR = "/certs"
# Server cipher lists for the tests: AES-256-GCM and ChaCha20-Poly1305 only.
STRICT_CIPHERSUITES = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
STRICT_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
)
# Every proxy image runs as this uid. The key file belongs to it.
SERVER_UID = 101
CA_PASSFILE = "pass.txt"
# The work directory of the Ansible controller container (specs/07).
ANSIBLE_WORK = "/work"
"""The passphrase file of the reference CA tests, in the volume. Each run makes it."""

_MAKE_CERT = (
    "set -eu; umask 077; "
    "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes "
    "-keyout /certs/tls.key -out /certs/tls.crt -days 2 -subj /CN=pqtk-test "
    "-addext subjectAltName=DNS:localhost 2>/dev/null; "
    "chmod 0444 /certs/tls.crt; chmod 0400 /certs/tls.key; "
    f"chown {SERVER_UID}:{SERVER_UID} /certs/tls.key /certs/tls.crt"
)


@dataclass(frozen=True)
class KeyKind:
    """How ``openssl`` makes one key of a test chain, and the digest for what it signs."""

    request: str
    """The ``openssl req`` arguments for a new key of this kind."""
    digest: str
    """The digest option when this key signs. Empty for ML-DSA and SLH-DSA: they have none."""


_P384 = KeyKind("-newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384", "-sha384")
_MLDSA87 = KeyKind("-newkey ML-DSA-87", "")
_MLDSA65 = KeyKind("-newkey ML-DSA-65", "")
_SLHDSA = KeyKind("-newkey SLH-DSA-SHA2-256s", "")
# The chains of specs/08-private-pki-mldsa.md, Part 1: root, issuing CA, leaf.
PKI_CHAINS = {
    "classical": (_P384, _P384, _P384),
    "mldsa": (_MLDSA87, _MLDSA65, _MLDSA65),
    "slhdsa-root": (_SLHDSA, _MLDSA65, _MLDSA65),
}


class DockerError(RuntimeError):
    """A ``docker`` command failed."""


def docker(
    *args: str, check: bool = True, timeout: float = 180, stdin: str = ""
) -> subprocess.CompletedProcess[str]:
    """Run ``docker`` with an argument list. Stderr goes into stdout."""
    result = subprocess.run(
        ["docker", *args],
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and result.returncode != 0:
        raise DockerError(f"docker {' '.join(args)} failed ({result.returncode}):\n{result.stdout}")
    return result


def compose(*args: str, check: bool = True, timeout: float = 1800) -> str:
    """Run Docker Compose with an argument list. Stderr goes into stdout.

    Use the ``docker compose`` plugin when the Docker CLI has it. Some hosts
    have only the standalone ``docker-compose`` binary.
    """
    plugin = subprocess.run(
        ["docker", "compose", "version"], capture_output=True, text=True, check=False
    )
    command = ["docker", "compose"] if plugin.returncode == 0 else ["docker-compose"]
    result = subprocess.run(
        [*command, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and result.returncode != 0:
        raise DockerError(f"{' '.join(command + list(args))} failed:\n{result.stdout}")
    return result.stdout


@dataclass(frozen=True)
class ProbeRun:
    """One run of the probe CLI."""

    exit_code: int
    stdout: str
    stderr: str

    @property
    def json(self) -> dict[str, Any]:
        """The JSON document on stdout. It must match the published schema (PRB-R5)."""
        loaded = json.loads(self.stdout)
        if not isinstance(loaded, dict):
            raise ValueError("the probe output is not a JSON object")
        validate_probe_result(loaded)
        return loaded


@dataclass(frozen=True)
class CurlResult:
    """One HTTP request through ``curl``."""

    exit_code: int
    status: int
    body: str


@dataclass
class Container:
    """A container that the harness started."""

    name: str
    alias: str

    def logs(self) -> str:
        """Stdout and stderr of the container."""
        return docker("logs", self.name).stdout

    def stdout(self) -> str:
        """Stdout of the container alone."""
        result = subprocess.run(
            ["docker", "logs", self.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=60,
            check=True,
        )
        return result.stdout

    def stderr(self) -> str:
        """Stderr of the container alone."""
        result = subprocess.run(
            ["docker", "logs", self.name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
            check=True,
        )
        return result.stderr

    def wait_for_stderr(self, text: str, timeout: float = 30) -> None:
        """Wait until stderr holds ``text``. Fail when the container stops first."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if text in self.stderr():
                return
            if not self.running():
                break
            time.sleep(0.2)
        if text in self.stderr():
            return
        raise TimeoutError(f"{self.name}: no {text!r} in stderr:\n{self.logs()}")

    def access_log(self) -> list[dict[str, Any]]:
        """The access log: every stdout line is one JSON object that matches the schema."""
        lines: list[dict[str, Any]] = []
        for raw in self.stdout().splitlines():
            if raw.strip():
                line = json.loads(raw)
                validate_access_log(line)
                lines.append(line)
        return lines

    def log_line_for(self, path: str, timeout: float = 15) -> dict[str, Any]:
        """Wait for the access log line of one request path."""
        deadline = time.monotonic() + timeout
        while True:
            for entry in self.access_log():
                if entry.get("path") == path:
                    return entry
            if time.monotonic() > deadline:
                raise AssertionError(f"{self.name}: no access log line for {path}")
            time.sleep(0.25)

    def running(self) -> bool:
        """True while the container runs."""
        out = docker("inspect", "-f", "{{.State.Running}}", self.name).stdout.strip()
        return out == "true"

    def wait(self, timeout: float = 60) -> int:
        """Wait for the container to exit. Return its exit code."""
        out = docker("wait", self.name, timeout=timeout).stdout.strip()
        return int(out.splitlines()[-1])

    def inspect(self, template: str) -> str:
        """Read one ``docker inspect`` template."""
        return docker("inspect", "-f", template, self.name).stdout.strip()

    def exec(self, *command: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        """Run a command in the container."""
        return docker("exec", self.name, *command, check=check)


@dataclass
class Harness:
    """A private Docker network, a certificate volume, and the clients."""

    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    toolbox_image: str = field(default_factory=lambda: pinned("NGINX_IMAGE"))
    probe_image: str = field(
        default_factory=lambda: os.environ.get(names.ENV_PREFIX + "PROBE_IMAGE", names.PROBE_IMAGE)
    )
    _containers: list[Container] = field(default_factory=list)
    ansible_image: str = names.ANSIBLE_IMAGE
    _volumes: list[str] = field(default_factory=list)
    _ansible_volume: str | None = None

    @property
    def network(self) -> str:
        return f"{names.PREFIX}t-{self.run_id}-net"

    @property
    def cert_volume(self) -> str:
        return f"{names.PREFIX}t-{self.run_id}-certs"

    def __enter__(self) -> Self:
        docker("network", "create", self.network)
        docker("volume", "create", self.cert_volume)
        docker(
            "run", "--rm", "-v", f"{self.cert_volume}:{CERT_DIR}",
            self.toolbox_image, "sh", "-c", _MAKE_CERT,
        )  # fmt: skip
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        for container in self._containers:
            docker("rm", "-f", "-v", container.name, check=False)
        docker("network", "rm", self.network, check=False)
        docker("volume", "rm", self.cert_volume, *self._volumes, check=False)

    # -- servers ---------------------------------------------------------

    def start(
        self,
        image: str,
        alias: str,
        *,
        command: Sequence[str] = (),
        env: Mapping[str, str] | None = None,
        files: Mapping[str, Path] | None = None,
        certs: bool = True,
        entrypoint: str | None = None,
        docker_args: Sequence[str] = (),
        network: str | None = None,
    ) -> Container:
        """Create a container on the network, copy files into it, and start it.

        ``alias`` is its host name on the network. ``files`` maps a container
        path to a local file; the harness copies it before the start.
        ``entrypoint`` replaces the image entrypoint; an empty string removes it.
        ``docker_args`` are more ``docker create`` arguments.
        ``network`` replaces the test network, for example ``container:<name>``
        to share the network namespace of another container.
        """
        name = f"{names.PREFIX}t-{self.run_id}-{alias}"
        args = ["create", "--name", name]
        if network is None:
            args += ["--network", self.network, "--network-alias", alias]
        else:
            args += ["--network", network]
        if certs:
            args += ["-v", f"{self.cert_volume}:{CERT_DIR}:ro"]
        for key, value in (env or {}).items():
            args += ["-e", f"{key}={value}"]
        if entrypoint is not None:
            args += ["--entrypoint", entrypoint]
        docker(*args, *docker_args, image, *command)
        container = Container(name=name, alias=alias)
        self._containers.append(container)
        for target, source in (files or {}).items():
            docker("cp", str(source), f"{name}:{target}")
        docker("start", name)
        return container

    def make_volume(self, name: str) -> str:
        """Create one more Docker volume for this run. Return its name."""
        volume = f"{names.PREFIX}t-{self.run_id}-{name}"
        docker("volume", "create", volume)
        self._volumes.append(volume)
        return volume

    def start_proxy(
        self,
        image: str,
        alias: str,
        env: Mapping[str, str],
        *,
        files: Mapping[str, Path] | None = None,
        port: int = 8443,
        docker_args: Sequence[str] = (),
    ) -> Container:
        """Start a proxy image and wait for the end of its startup sequence."""
        container = self.start(image, alias, env=env, files=files, docker_args=docker_args)
        container.wait_for_stderr("self-test")
        self.wait_tls(alias, port)
        return container

    def write_cert_file(self, name: str, text: str) -> None:
        """Replace one file in the certificate volume with ``text`` (to break it on purpose)."""
        docker(
            "run", "--rm", "-i", "-v", f"{self.cert_volume}:{CERT_DIR}", self.toolbox_image,
            "sh", "-c", f"cat > {CERT_DIR}/{name}",
            stdin=text,
        )  # fmt: skip

    def served_cert_fingerprint(self, host: str, port: int) -> str:
        """The SHA-256 fingerprint of the certificate that a server presents."""
        script = (
            f"openssl s_client -connect {host}:{port} </dev/null 2>/dev/null "
            "| openssl x509 -noout -fingerprint -sha256"
        )
        out = docker(
            "run", "--rm", "--network", self.network, self.toolbox_image, "sh", "-c", script
        ).stdout.strip()  # fmt: skip
        if "Fingerprint=" not in out:
            raise DockerError(f"no certificate from {host}:{port}: {out}")
        return out.rpartition("=")[2]

    def tls_read(self, host: str, port: int, seconds: int = 2) -> str:
        """Open a TLS connection, send nothing, and return what the server sends."""
        script = f"sleep {seconds} | openssl s_client -connect {host}:{port} -quiet 2>/dev/null"
        return docker(
            "run", "--rm", "--network", self.network, self.toolbox_image, "sh", "-c", script,
            check=False,
        ).stdout  # fmt: skip

    def request_loop(self, name: str, url: str, count: int) -> Container:
        """Start a client that makes ``count`` requests, one after the other.

        It prints one HTTP status per request (``000`` for a failed connection).
        Each request is a new TLS connection.
        """
        script = (
            f"i=0; while [ $i -lt {count} ]; do "
            f"curl -sk -o /dev/null --max-time 10 -w '%{{http_code}}\\n' {url} || true; "
            "i=$((i+1)); done"
        )
        return self.start(self.toolbox_image, name, certs=False, command=["sh", "-c", script])

    def make_cert(self, name: str, *key_args: str) -> None:
        """Make one more self-signed certificate in the volume: ``<name>.crt`` and ``<name>.key``.

        ``key_args`` are the ``openssl req`` arguments for the key, for example
        ``"-newkey", "rsa:3072"``. The key is made per run and never leaves the volume.
        """
        docker(
            "run", "--rm", "-v", f"{self.cert_volume}:{CERT_DIR}", self.toolbox_image,
            "openssl", "req", "-x509", *key_args, "-nodes",
            "-keyout", f"{CERT_DIR}/{name}.key", "-out", f"{CERT_DIR}/{name}.crt",
            "-days", "2", "-subj", f"/CN={names.PREFIX}-test-{name}",
        )  # fmt: skip
        docker(
            "run", "--rm", "-v", f"{self.cert_volume}:{CERT_DIR}", self.toolbox_image,
            "sh", "-c",
            f"chmod 0400 {CERT_DIR}/{name}.key && chmod 0444 {CERT_DIR}/{name}.crt && "
            f"chown {SERVER_UID}:{SERVER_UID} {CERT_DIR}/{name}.key {CERT_DIR}/{name}.crt",
        )  # fmt: skip

    def make_chain(self, name: str, dns_name: str) -> None:
        """Make a CA and a leaf that it signed: ``<name>-ca.crt``, ``<name>.crt``, ``<name>.key``.

        The leaf is valid for ``dns_name`` only. The CA key is deleted after use.
        """
        script = (
            "set -eu; umask 077; cd /certs; "
            "ec='-newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes'; "
            f"openssl req -x509 $ec -keyout {name}-ca.key -out {name}-ca.crt -days 2 "
            f"-subj /CN={names.PREFIX}-test-ca 2>/dev/null; "
            f"openssl req -new $ec -keyout {name}.key -out {name}.csr "
            f"-subj /CN={dns_name} 2>/dev/null; "
            f"printf 'subjectAltName=DNS:{dns_name}\nbasicConstraints=CA:FALSE\n' > {name}.ext; "
            f"openssl x509 -req -in {name}.csr -CA {name}-ca.crt -CAkey {name}-ca.key "
            f"-CAcreateserial -days 2 -sha384 -extfile {name}.ext -out {name}.crt 2>/dev/null; "
            f"rm {name}-ca.key {name}.csr {name}.ext; "
            f"chmod 0444 {name}.crt {name}-ca.crt; chmod 0400 {name}.key; "
            f"chown {SERVER_UID}:{SERVER_UID} {name}.key {name}.crt"
        )
        docker(
            "run", "--rm", "-v", f"{self.cert_volume}:{CERT_DIR}",
            self.toolbox_image, "sh", "-c", script,
        )  # fmt: skip

    def make_pki(self, name: str, kind: str, dns_name: str, *, key_form: str = "seed-only") -> None:
        """Make a chain of three certificates (specs/08, Part 1): a root, an issuing CA, a leaf.

        ``key_form`` is the form of an ML-DSA leaf key file: ``seed-only`` (what Go and
        BoringSSL read), ``seed-priv`` (the OpenSSL default: both), or ``priv-only``.
        It has no effect on a classical leaf key.

        ``kind`` is a key of ``PKI_CHAINS``. The files in the volume:
        ``<name>-root.crt`` (what a client trusts), ``<name>-ca.crt`` (the issuing CA),
        ``<name>-leaf.crt``, ``<name>.crt`` (the leaf, then the issuing CA: what a
        server sends), and ``<name>.key``. Both CA keys are deleted after use.
        """
        root, issuing, leaf = PKI_CHAINS[kind]
        script = (
            "set -eu; umask 077; cd /certs; "
            f"printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' "
            f"> {name}.caext; "
            f"printf 'subjectAltName=DNS:{dns_name}\nbasicConstraints=CA:FALSE\n' > {name}.ext; "
            f"openssl req -x509 {root.request} -nodes -keyout {name}-root.key "
            f"-out {name}-root.crt -days 3 -subj '/CN={names.PREFIX} test root {kind}' "
            "-addext basicConstraints=critical,CA:TRUE "
            # A strict client (Python 3.13 and later) refuses a CA with no key usage.
            "-addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null; "
            f"openssl req -new {issuing.request} -nodes -keyout {name}-ca.key -out {name}-ca.csr "
            f"-subj '/CN={names.PREFIX} test issuing CA {kind}' 2>/dev/null; "
            f"openssl x509 -req -in {name}-ca.csr -CA {name}-root.crt -CAkey {name}-root.key "
            f"-CAcreateserial -days 2 {root.digest} -extfile {name}.caext "
            f"-out {name}-ca.crt 2>/dev/null; "
            f"openssl req -new {leaf.request} -nodes -keyout {name}.key -out {name}.csr "
            f"-subj /CN={dns_name} 2>/dev/null; "
            f"openssl x509 -req -in {name}.csr -CA {name}-ca.crt -CAkey {name}-ca.key "
            f"-CAcreateserial -days 2 {issuing.digest} -extfile {name}.ext "
            f"-out {name}-leaf.crt 2>/dev/null; "
            f"cat {name}-leaf.crt {name}-ca.crt > {name}.crt; "
            + (
                f"openssl pkey -in {name}.key -provparam ml-dsa.output_formats={key_form} "
                f"-out {name}.key.new; mv {name}.key.new {name}.key; "
                if leaf.request.startswith("-newkey ML-DSA")
                else ""
            )
            + f"rm -f {name}-root.key {name}-ca.key {name}-ca.csr {name}.csr {name}.caext "
            f"{name}.ext {name}-root.srl {name}-ca.srl; "
            f"chmod 0444 {name}.crt {name}-leaf.crt {name}-ca.crt {name}-root.crt; "
            f"chmod 0400 {name}.key; chown {SERVER_UID}:{SERVER_UID} {name}.key {name}.crt"
        )
        docker(
            "run", "--rm", "-v", f"{self.cert_volume}:{CERT_DIR}",
            self.toolbox_image, "sh", "-c", script,
        )  # fmt: skip

    def make_cross_signed(self, name: str, dns_name: str) -> None:
        """Make one issuing CA with two certificates (specs/08, Part 1, fact 7).

        One ML-DSA-65 issuing CA key gets a certificate from an SLH-DSA root and one from
        an ML-DSA-87 root. Files: ``<name>-slh-root.crt``, ``<name>-ml-root.crt``, and
        ``<name>.crt``: the leaf, the CA certificate of the SLH-DSA root, then the CA
        certificate of the ML-DSA root. ``<name>.key`` has the seed-only form.
        """
        script = (
            "set -eu; umask 077; cd /certs; "
            f"printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' "
            f"> {name}.caext; "
            f"printf 'subjectAltName=DNS:{dns_name}\nbasicConstraints=CA:FALSE\n' > {name}.ext; "
            "for pair in slh:SLH-DSA-SHA2-256s ml:ML-DSA-87; do "
            "kind=${pair%%:*}; algorithm=${pair##*:}; "
            f"openssl req -x509 -newkey $algorithm -nodes -keyout {name}-$kind-root.key "
            f'-out {name}-$kind-root.crt -days 3 -subj "/CN={names.PREFIX} test root $kind" '
            "-addext basicConstraints=critical,CA:TRUE "
            "-addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null; done; "
            f"openssl req -new -newkey ML-DSA-65 -nodes -keyout {name}-ca.key -out {name}-ca.csr "
            f"-subj '/CN={names.PREFIX} test issuing CA' 2>/dev/null; "
            "for kind in slh ml; do "
            f"openssl x509 -req -in {name}-ca.csr -CA {name}-$kind-root.crt "
            f"-CAkey {name}-$kind-root.key -CAcreateserial -days 2 -extfile {name}.caext "
            f"-out {name}-ca-$kind.crt 2>/dev/null; done; "
            f"openssl req -new -newkey ML-DSA-65 -nodes -keyout {name}.key -out {name}.csr "
            f"-subj /CN={dns_name} 2>/dev/null; "
            f"openssl x509 -req -in {name}.csr -CA {name}-ca-ml.crt -CAkey {name}-ca.key "
            f"-CAcreateserial -days 2 -extfile {name}.ext -out {name}-leaf.crt 2>/dev/null; "
            f"cat {name}-leaf.crt {name}-ca-slh.crt {name}-ca-ml.crt > {name}.crt; "
            f"openssl pkey -in {name}.key -provparam ml-dsa.output_formats=seed-only "
            f"-out {name}.key.new; mv {name}.key.new {name}.key; "
            f"rm -f {name}-slh-root.key {name}-ml-root.key {name}-ca.key {name}-ca.csr "
            f"{name}.csr {name}.caext {name}.ext {name}*.srl; "
            f"chmod 0444 {name}*.crt; chmod 0400 {name}.key; "
            f"chown {SERVER_UID}:{SERVER_UID} {name}.key {name}.crt"
        )
        docker(
            "run", "--rm", "-v", f"{self.cert_volume}:{CERT_DIR}",
            self.toolbox_image, "sh", "-c", script,
        )  # fmt: skip

    def toolbox(self, script: str, *, check: bool = True) -> subprocess.CompletedProcess[str]:
        """Run a shell script in the toolbox image, in the certificate volume."""
        return docker(
            "run", "--rm", "-v", f"{self.cert_volume}:{CERT_DIR}", "-w", CERT_DIR,
            self.toolbox_image, "sh", "-c", script,
            check=check,
        )  # fmt: skip

    def ca(
        self, *args: str, image: str | None = None, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        """Run the reference CA script ``pki/pqtk-ca.sh`` (specs/08, Part 2).

        The working directory is the certificate volume, so a relative ``--dir`` is a
        directory in the volume. ``image`` is another image with ``openssl``.
        """
        return docker(
            "run", "--rm", "-v", f"{self.cert_volume}:{CERT_DIR}", "-w", CERT_DIR,
            "-v", f"{REPO_ROOT / 'pki'}:/pki:ro",
            image or self.toolbox_image, "sh", "/pki/pqtk-ca.sh", *args,
            check=check,
        )  # fmt: skip

    def reference_ca(self, name: str, *, slh: str | None = None, cnsa: bool = False) -> str:
        """Make a root and an issuing CA with the documented flow of ``pki/pqtk-ca.sh``.

        Return the issuing directory. ``slh`` is the algorithm of a second, SLH-DSA
        root (the cross-signed form). Files in the volume: ``<name>-root.crt`` (the
        ML-DSA root), and with ``slh``: ``<name>-slh-root.crt`` and
        ``<name>-both-root.crt``.
        """
        profile = ["--profile", "cnsa"] if cnsa else []
        passfile = CA_PASSFILE
        self.toolbox(f"[ -f {passfile} ] || echo 'a test passphrase, made per run' > {passfile}")
        self.ca("init-root", "--dir", f"{name}-rootdir", "--passfile", passfile, *profile)
        self.ca("init-issuing", "--dir", f"{name}-ca", *profile)
        self.ca(
            "sign-issuing", "--dir", f"{name}-rootdir", "--csr", f"{name}-ca/ca.csr",
            "--out", f"{name}-ca-ml.crt", "--passfile", passfile,
        )  # fmt: skip
        install = ["--cert", f"{name}-ca-ml.crt", "--root", f"{name}-rootdir/ca.crt"]
        self.toolbox(f"cp {name}-rootdir/ca.crt {name}-root.crt")
        if slh:
            self.ca("init-root", "--dir", f"{name}-slhdir", "--algorithm", slh,
                    "--passfile", passfile)  # fmt: skip
            self.ca(
                "sign-issuing", "--dir", f"{name}-slhdir", "--csr", f"{name}-ca/ca.csr",
                "--out", f"{name}-ca-slh.crt", "--passfile", passfile,
            )  # fmt: skip
            install += ["--cert", f"{name}-ca-slh.crt", "--root", f"{name}-slhdir/ca.crt"]
            self.toolbox(f"cp {name}-slhdir/ca.crt {name}-slh-root.crt")
        self.ca("install-issuing", "--dir", f"{name}-ca", *install)
        if slh:
            self.toolbox(f"cp {name}-ca/roots.crt {name}-both-root.crt")
        return f"{name}-ca"

    def reference_leaf(self, issuing: str, host: str, *more: str) -> dict[str, str]:
        """Issue a leaf for ``host`` into ``<host>-tls``. Return the proxy settings for it."""
        self.ca("issue", "--dir", issuing, "--dns", host, "--out", f"{host}-tls", *more)
        # The deploy step of the docs: the server user must be able to read the files.
        self.toolbox(f"chown -R {SERVER_UID}:{SERVER_UID} {host}-tls")
        return {
            "PQTK_BACKEND": "backend:80",
            "PQTK_CERT": f"{CERT_DIR}/{host}-tls/tls.crt",
            "PQTK_KEY": f"{CERT_DIR}/{host}-tls/tls.key",
        }

    def openssl_verify(self, name: str, root: str | None = None) -> bool:
        """``openssl verify`` for the leaf of ``make_pki``. ``root`` names another chain's root."""
        result = docker(
            "run", "--rm", "-v", f"{self.cert_volume}:{CERT_DIR}:ro", self.toolbox_image,
            "openssl", "verify", "-CAfile", f"{CERT_DIR}/{root or name}-root.crt",
            "-untrusted", f"{CERT_DIR}/{name}-ca.crt", f"{CERT_DIR}/{name}-leaf.crt",
            check=False,
        )  # fmt: skip
        return result.returncode == 0

    def openssl_verified_client(
        self,
        host: str,
        port: int,
        root: str,
        *,
        groups: str | None = None,
        sigalgs: str | None = None,
        server_name: str | None = None,
    ) -> SClientResult:
        """A handshake with ``openssl s_client`` that trusts one root only and stops on an error.

        ``root`` names the file ``<root>-root.crt`` in the volume. ``sigalgs`` is the
        signature algorithm list of the client. ``server_name`` is the name in the
        ``server_name`` extension; with None, the client sends no such extension.
        """
        more = ["-groups", groups] if groups is not None else []
        more += ["-sigalgs", sigalgs] if sigalgs is not None else []
        more += ["-noservername"] if server_name is None else ["-servername", server_name]
        result = docker(
            "run", "--rm", "-i", "--network", self.network,
            "-v", f"{self.cert_volume}:{CERT_DIR}:ro", self.toolbox_image,
            "openssl", "s_client", "-connect", f"{host}:{port}", "-brief",
            "-CAfile", f"{CERT_DIR}/{root}-root.crt", "-verify_return_error",
            "-verify_hostname", host, *more,
            check=False,
        )  # fmt: skip
        return parse_s_client(result.stdout)

    def cert_text(self, name: str = "tls") -> str:
        """The ``openssl x509 -text`` form of a certificate in the volume."""
        return docker(
            "run", "--rm", "-v", f"{self.cert_volume}:{CERT_DIR}:ro", self.toolbox_image,
            "openssl", "x509", "-in", f"{CERT_DIR}/{name}.crt", "-noout", "-text",
        ).stdout  # fmt: skip

    def openssl_server(
        self,
        alias: str,
        groups: str | None,
        port: int = 4433,
        *,
        cert: str = "tls",
        ciphersuites: str | None = STRICT_CIPHERSUITES,
        ciphers: str | None = STRICT_CIPHERS,
        extra: Sequence[str] = (),
    ) -> Container:
        """Start ``openssl s_server`` (OpenSSL 3.5).

        ``groups`` is the server group list; ``None`` keeps the OpenSSL default.
        ``cert`` names a certificate in the volume.
        ``ciphersuites`` (TLS 1.3) and ``ciphers`` (TLS 1.2) default to the
        AES-256-GCM and ChaCha20-Poly1305 suites; ``None`` keeps the OpenSSL default.
        """
        command = [
            "openssl", "s_server", "-accept", str(port), "-www",
            "-cert", f"{CERT_DIR}/{cert}.crt", "-key", f"{CERT_DIR}/{cert}.key",
        ]  # fmt: skip
        if groups is not None:
            command += ["-groups", groups]
        if ciphersuites is not None:
            command += ["-ciphersuites", ciphersuites]
        if ciphers is not None:
            command += ["-cipher", ciphers]
        command += list(extra)
        container = self.start(self.toolbox_image, alias, command=command)
        self.wait_tls(alias, port)
        return container

    def wait_tls(self, host: str, port: int, timeout: float = 30) -> None:
        """Wait until a TCP connection to ``host:port`` gets a TLS answer or a TLS alert."""
        deadline = time.monotonic() + timeout
        last = ""
        while time.monotonic() < deadline:
            last = self._s_client(host, port, []).stdout
            if "Protocol version:" in last or "alert" in last:
                return
            time.sleep(0.5)
        raise TimeoutError(f"no TLS listener at {host}:{port} after {timeout}s:\n{last}")

    # -- clients ---------------------------------------------------------

    def _s_client(
        self, host: str, port: int, extra: Sequence[str]
    ) -> subprocess.CompletedProcess[str]:
        return docker(
            "run", "--rm", "-i", "--network", self.network, self.toolbox_image,
            "openssl", "s_client", "-connect", f"{host}:{port}", "-brief", *extra,
            check=False,
        )  # fmt: skip

    def openssl_version(self) -> str:
        """The version line of the independent client."""
        return docker("run", "--rm", self.toolbox_image, "openssl", "version").stdout.strip()

    def openssl_client(
        self,
        host: str,
        port: int,
        *,
        groups: str | None = None,
        tls12: bool = False,
        args: Sequence[str] = (),
    ) -> SClientResult:
        """Make one handshake with ``openssl s_client``. Read the negotiated group.

        ``groups`` is the client group list. The client sends a key share for the first group.
        ``args`` are more ``s_client`` arguments.
        """
        extra: list[str] = list(args)
        if groups is not None:
            extra += ["-groups", groups]
        if tls12:
            extra += ["-tls1_2"]
        return parse_s_client(self._s_client(host, port, extra).stdout)

    def legacy_client(self, host: str, port: int, version: str) -> str:
        """Offer one old TLS version with an OpenSSL 1.1.1 client. Return its output.

        ``version`` is an ``s_client`` flag: ``-tls1``, ``-tls1_1``, or ``-tls1_2``.
        The Debian config of that image turns the old versions off; the empty
        config and security level 0 turn them on again, for this test client only.
        """
        return docker(
            "run", "--rm", "-i", "--network", self.network, "-e", "OPENSSL_CONF=/dev/null",
            pinned("OPENSSL_111_IMAGE"), "openssl", "s_client", "-connect", f"{host}:{port}",
            version, "-cipher", "DEFAULT@SECLEVEL=0",
            check=False,
        ).stdout  # fmt: skip

    def legacy_server(self, alias: str, port: int = 4433) -> Container:
        """Start an OpenSSL 1.1.1 server that accepts TLS 1.0 and later: the control case."""
        container = self.start(
            pinned("OPENSSL_111_IMAGE"),
            alias,
            env={"OPENSSL_CONF": "/dev/null"},
            command=[
                "openssl", "s_server", "-accept", str(port), "-www",
                "-cert", f"{CERT_DIR}/tls.crt", "-key", f"{CERT_DIR}/tls.key",
                "-cipher", "DEFAULT@SECLEVEL=0",
            ],
        )  # fmt: skip
        self.wait_tls(alias, port)
        return container

    def probe(self, *args: str, timeout: float = 60, certs: bool = False) -> ProbeRun:
        """Run the probe CLI in a container on the network.

        ``certs`` mounts the certificate volume read-only, for ``--ca-file``.
        """
        mount = ["-v", f"{self.cert_volume}:{CERT_DIR}:ro"] if certs else []
        result = subprocess.run(
            ["docker", "run", "--rm", "--network", self.network, *mount, self.probe_image, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return ProbeRun(result.returncode, result.stdout, result.stderr)

    def probe_with_openssl(self, image: str, *args: str, timeout: float = 120) -> ProbeRun:
        """Run the probe from an image that also holds the ``openssl`` CLI.

        The probe image is empty, so ``--cross-check`` cannot work there. The
        proxy images hold the probe and OpenSSL 3.5.
        """
        result = subprocess.run(
            ["docker", "run", "--rm", "--network", self.network,
             "--entrypoint", names.PROBE_BIN, image, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )  # fmt: skip
        return ProbeRun(result.returncode, result.stdout, result.stderr)

    def ssh_negotiated(self, client_image: str, host: str, port: int) -> tuple[str, list[str]]:
        """Start a real key exchange with the OpenSSH client of ``client_image``.

        Return the negotiated key exchange algorithm and the server's list, both
        from ``ssh -vv``. The client does not authenticate: the facts come before that.
        """
        result = subprocess.run(
            ["docker", "run", "--rm", "--network", self.network, "--entrypoint", "ssh",
             client_image, "-vv", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null", "-p", str(port), f"nobody@{host}", "true"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )  # fmt: skip
        log = result.stderr
        negotiated = re.search(r"^debug1: kex: algorithm: (\S+)", log, re.MULTILINE)
        peer = log.split("peer server KEXINIT proposal", 1)
        server_list = re.search(r"^debug2: KEX algorithms: (\S+)", peer[-1], re.MULTILINE)
        if not negotiated or not server_list or len(peer) != 2:
            raise DockerError(f"ssh -vv gave no key exchange for {host}:{port}:\n{log}")
        return negotiated.group(1), server_list.group(1).split(",")

    # -- SSH hosts and Ansible (specs/07) ----------------------------------

    def start_ssh_host(
        self, image: str, alias: str, *, timeout: float = 120, volumes: Sequence[str] = ()
    ) -> Container:
        """Start one test host (``tools/ssh-host``) and give the controller access to it.

        The host runs systemd, so the container is privileged. The public key of this
        run goes into the account ``admin``; the private key stays in the work volume.
        """
        self._ansible_setup()
        # A nested container runtime needs a real file system for its storage: the overlay
        # driver does not work on the overlay file system of this container.
        mounts = [
            part
            for index, path in enumerate(volumes)
            for part in ("-v", f"{self.make_volume(f'{alias}-{index}')}:{path}")
        ]
        host = self.start(
            image, alias, certs=False,
            docker_args=["--privileged", "--cgroupns=host",
                         "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", *mounts],
        )  # fmt: skip
        key = self.ansible_shell(f"cat {ANSIBLE_WORK}/id.pub").stdout.strip()
        deadline = time.monotonic() + timeout
        while True:
            done = host.exec(
                "sh", "-c",
                f"echo '{key}' > /home/admin/.ssh/authorized_keys"
                " && chown admin /home/admin/.ssh/authorized_keys"
                " && chmod 600 /home/admin/.ssh/authorized_keys",
                check=False,
            )  # fmt: skip
            login = self.ansible_shell(self._ssh_command(alias, "true"), check=False)
            if done.returncode == 0 and login.returncode == 0:
                return host
            if time.monotonic() > deadline:
                raise DockerError(f"no SSH login at {alias}:\n{login.stdout}\n{host.logs()}")
            time.sleep(1)

    def _ssh_command(self, alias: str, command: str, *options: str, port: int = 22) -> str:
        extra = " ".join(f"-o {option}" for option in options)
        return (
            f"ssh -i {ANSIBLE_WORK}/id -o BatchMode=yes -o StrictHostKeyChecking=no"
            f" -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 {extra}"
            f" -p {port} admin@{alias} {shlex.quote(command)}"
        )

    def _ansible_setup(self) -> None:
        if self._ansible_volume is None:
            self._ansible_volume = self.make_volume("ansible")
            self.ansible_shell(f"ssh-keygen -q -t ed25519 -N '' -f {ANSIBLE_WORK}/id")

    def ansible_shell(
        self, script: str, *, check: bool = True, timeout: float = 600
    ) -> subprocess.CompletedProcess[str]:
        """Run a shell script in the controller image, on the test network.

        The working directory is the work volume. The playbooks of the repository
        are at ``/ansible`` and ``profiles.toml`` is at ``/profiles.toml``, read only.
        """
        self._ansible_setup()
        return docker(
            "run", "--rm", "--network", self.network,
            "-v", f"{self._ansible_volume}:{ANSIBLE_WORK}", "-w", ANSIBLE_WORK,
            "-v", f"{REPO_ROOT / 'ansible'}:/ansible:ro",
            "-v", f"{REPO_ROOT / 'profiles.toml'}:/profiles.toml:ro",
            # The config generator of the repository, for a role that renders a TLS fragment:
            # `python3 -m pqtk_config.cli` with PYTHONPATH=/repo/python.
            "-v", f"{REPO_ROOT / 'python'}:/repo/python:ro",
            "-v", f"{REPO_ROOT / 'profiles.toml'}:/repo/profiles.toml:ro",
            "-v", f"{REPO_ROOT / 'support.toml'}:/repo/support.toml:ro",
            "-e", "PYTHONPATH=/repo/python", "-e", "PYTHONDONTWRITEBYTECODE=1",
            self.ansible_image, "sh", "-c", script,
            check=check, timeout=timeout,
        )  # fmt: skip

    def ansible_playbook(
        self, playbook: str, hosts: Sequence[str], *args: str, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        """Run one playbook of ``ansible/`` against the named test hosts."""
        lines = ["[all]", *hosts, "[all:vars]", "ansible_user=admin",
                 f"ansible_ssh_private_key_file={ANSIBLE_WORK}/id"]  # fmt: skip
        inventory = "\n".join(lines)
        command = " ".join(shlex.quote(part) for part in (
            "ansible-playbook", "-i", f"{ANSIBLE_WORK}/inventory", f"/ansible/{playbook}", *args
        ))  # fmt: skip
        return self.ansible_shell(
            f"printf '%s\\n' {shlex.quote(inventory)} > inventory && {command}", check=check
        )

    def ssh_login(
        self, alias: str, command: str = "true", *options: str, port: int = 22
    ) -> subprocess.CompletedProcess[str]:
        """Log in to a test host with the OpenSSH client of the controller image.

        ``options`` are ``-o`` options, for example ``KexAlgorithms=curve25519-sha256``.
        """
        return self.ansible_shell(
            self._ssh_command(alias, command, *options, port=port), check=False
        )

    def pqcscan(self, host: str, port: int, image: str = names.PQCSCAN_IMAGE) -> dict[str, Any]:
        """Run ``pqcscan tls-scan`` against one target. Return its result for the target.

        pqcscan lists the PQ and hybrid groups that a server supports. It
        completes no handshake, and it has its own ClientHello code.
        """
        result = subprocess.run(
            ["docker", "run", "--rm", "--network", self.network, image,
             "tls-scan", "-t", f"{host}:{port}", "-o", "/dev/stdout"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )  # fmt: skip
        if result.returncode != 0:
            raise DockerError(f"pqcscan failed ({result.returncode}):\n{result.stderr}")
        document = json.loads(result.stdout)
        tls = document["results"][0]["Tls"]
        if not isinstance(tls, dict):
            raise ValueError("pqcscan gave no TLS result")
        return tls

    def curl(self, url: str, *extra: str) -> CurlResult:
        """Make one HTTP request from the toolbox container. No certificate check."""
        result = docker(
            "run", "--rm", "--network", self.network, self.toolbox_image,
            "curl", "-sk", "--max-time", "15", "-w", "\n%{http_code}", *extra, url,
            check=False,
        )  # fmt: skip
        body, _, status = result.stdout.rpartition("\n")
        return CurlResult(result.returncode, int(status) if status.isdigit() else 0, body)
