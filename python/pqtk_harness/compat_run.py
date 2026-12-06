"""Run the requests of the client compatibility harness (specs/05).

The matrix test uses these functions. The command `pqtk-compat` uses them for two
more cases: your own client image against the reference server (CMP-R12), and the
clients of the repository against your own endpoint (CMP-R11).
"""

from __future__ import annotations

import argparse
import datetime
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pqtk_config
from pqtk_harness import compat, images, names
from pqtk_harness.compat import Client, Row, Version
from pqtk_harness.harness import CERT_DIR, Container, Harness, docker
from pqtk_harness.versions import REPO_ROOT, pinned

PORT = 8443
LINE = re.compile(r"^client: (?P<client>.+?); tls: (?P<tls>.+)$", re.MULTILINE)
ERROR = re.compile(r"^(?:error: |curl: \(\d+\) |wget: )(?P<text>.+)$", re.MULTILINE)


def today() -> datetime.date:
    return datetime.datetime.now(tz=datetime.UTC).date()


def image_tag(client: Client, version: Version) -> str:
    suffix = re.sub(r"[^a-z0-9]+", "-", version.label.lower()).strip("-")
    return f"{names.PREFIX}-client-{client.directory}:dev" + (f"-{suffix}" if suffix else "")


def build_client(client: Client, version: Version) -> str:
    """Build the image of one client version. The base is pinned by digest."""
    tag = image_tag(client, version)
    docker(
        "build", "-q", "-f", str(client.path / "Dockerfile"),
        "--build-arg", f"{client.arg}={pinned(version.base)}", "-t", tag, str(client.path),
        timeout=1800,
    )  # fmt: skip
    return tag


def start_servers(
    harness: Harness, image: str, backend: str = "backend:80"
) -> dict[str, Container]:
    """One `pqtk-nginx` per profile, with a classical certificate chain: the question
    is the key exchange, and each client accepts that chain."""
    started = {}
    for profile in compat.PROFILES:
        host = f"compat-{profile}"
        harness.make_pki(host, "classical", host)
        env = {
            "PQTK_BACKEND": backend,
            "PQTK_SERVICE": host,
            "PQTK_PROFILE": profile,
            "PQTK_CERT": f"/certs/{host}.crt",
            "PQTK_KEY": f"/certs/{host}.key",
        }
        started[profile] = harness.start_proxy(image, host, env)
    return started


def log_line(server: Container, path: str) -> dict[str, object] | None:
    """The access log line of one request. The log is the source of truth."""
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        for line in server.access_log():
            if line.get("path") == path:
                return line
        time.sleep(0.3)
    return None


def new_line(server: Container, before: int) -> dict[str, object] | None:
    """The first log line after `before` lines that has a negotiated group (the tcp mode)."""
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        for line in server.access_log()[before:]:
            if line.get("tls_group"):
                return line
        time.sleep(0.3)
    return None


def error_text(output: str, host: str) -> str:
    """The stable part of the error of a client: no host name, address, or thread number."""
    found = ERROR.search(output)
    if not found:
        return ""
    text = re.sub(r'Get "[^"]+": ', "", found["text"]).split(" / cause:")[0][:300]
    text = re.sub(r"\b[0-9A-F]{12,16}:error:", "error:", text.replace(host, "HOST"))
    # An address of the test network is another one in each run.
    return re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "ADDRESS", text)


class ClientOutputError(AssertionError):
    """The output of a client does not follow the rules of `clients/README.md`."""


def request(
    harness: Harness, server: Container, image: str, client: Client, version: Version,
    profile: str, pq: bool, address: str = "",
) -> tuple[Row, str]:  # fmt: skip
    """One request of one client version. Return the row and the client output.

    `address` is another `host:port` for the client than the server itself, for example
    a relay in front of the server. The certificate of the server must have that host name.
    """
    host = server.alias
    target = address or f"{host}:{PORT}"
    trust = target.rpartition(":")[0]
    before = len(server.access_log())
    request_id = f"m-{uuid.uuid4().hex[:12]}"
    env = ["-e", "PQTK_PQ=on"] if pq else []
    command = [
        "docker", "run", "--rm", "--network", harness.network,
        "-v", f"{harness.cert_volume}:{CERT_DIR}:ro",
        "-e", f"PQTK_URL=https://{target}",
        "-e", f"PQTK_CA_FILE={CERT_DIR}/{trust}-root.crt",
        "-e", f"PQTK_REQUEST_ID={request_id}", *env,
        image,
    ]  # fmt: skip
    try:
        run = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False)
    except subprocess.TimeoutExpired as late:
        raise ClientOutputError("the client did not end in 180 seconds") from late
    output = run.stdout + run.stderr
    identity = LINE.search(output)
    if not identity:
        raise ClientOutputError(f"the client printed no `client: ...; tls: ...` line:\n{output}")
    if client.stage == "http":
        line = log_line(server, f"/{request_id}")
    else:
        line = new_line(server, before)
    # The cross-check: the client's own report agrees with the server log.
    if (run.returncode == 0) != (line is not None):
        raise ClientOutputError(
            f"the exit code {run.returncode} of the client does not agree with the server log "
            f"({'a' if line else 'no'} line for the request):\n{output}"
        )
    error = "" if line else error_text(output, trust)
    if line is None and not error:
        raise ClientOutputError(f"the client failed and printed no `error: ` line:\n{output}")
    row = Row(
        client=client.directory,
        label=version.label,
        profile=profile,
        pq=pq,
        name=client.name,
        family=client.family,
        version=identity["client"],
        tls_lib=identity["tls"],
        result="pass" if line else "fail",
        group=str(line["tls_group"]) if line else "",
        tls_version=str(line["tls_version"]) if line else "",
        error=error,
        tested=today(),
        tool=f"pqtk {pqtk_config.__version__}",
        server=compat.STAGES[client.stage],
    )
    return row, output


def _ensure_reference_images() -> str:
    """Build the probe image and `pqtk-nginx` from this repository. Return the nginx tag."""
    dockerfile = str(REPO_ROOT / "images" / "Dockerfile")
    docker("build", "-q", "-f", dockerfile, "--target", "probe", "-t", names.PROBE_IMAGE,
           str(REPO_ROOT), timeout=1800)  # fmt: skip
    spec = images.NGINX
    docker("build", "-q", "-f", dockerfile, "--target", spec.target,
           "--build-arg", f"{spec.build_arg}={pinned(spec.base_pin)}", "-t", spec.tag,
           str(REPO_ROOT), timeout=1800)  # fmt: skip
    return spec.tag


def _client_image(args: argparse.Namespace) -> int:
    """CMP-R12: your client image against `pqtk-nginx` under each profile."""
    yours = Client("your-image", args.image, "Yours", "", (Version("", ""),), "")
    nginx = _ensure_reference_images()
    failed = False
    with Harness() as harness:
        harness.start(pinned("NGINX_IMAGE"), "backend", certs=False)
        servers = start_servers(harness, nginx)
        for profile in args.profile or compat.PROFILES:
            try:
                row, _ = request(harness, servers[profile], args.image, yours, yours.versions[0],
                                 profile, args.pq)  # fmt: skip
            except ClientOutputError as error:
                print(f"{profile}: {error}", file=sys.stderr)
                failed = True
                continue
            result = row.group if row.result == "pass" else f"fails: {row.error}"
            print(f"{profile:12} {row.version} ({row.tls_lib}): {result}")
    return 2 if failed else 0


def _endpoint(args: argparse.Namespace) -> int:
    """CMP-R11: the clients of the repository against your endpoint.

    The harness cannot read the log of your server. The result is the report of the client
    only, and each request has its own path, so you can find it in your log.
    """
    wanted = set(args.client or [])
    selected = [
        client
        for client in compat.clients()
        if client.stage == "http"
        and not client.blocked
        and (not wanted or client.directory in wanted)
    ]
    missing = wanted - {client.directory for client in selected}
    if missing:
        print(f"pqtk-compat: no such client: {', '.join(sorted(missing))}", file=sys.stderr)
        return 2
    ca_file = Path(args.ca_file)
    if not ca_file.is_file():
        print(f"pqtk-compat: no CA file {ca_file}", file=sys.stderr)
        return 2
    network = ["--network", args.docker_network] if args.docker_network else []
    print("The result is the report of each client. For the negotiated group, find the "
          "request path in the log of your server.")  # fmt: skip
    for client in selected:
        for version in client.versions:
            image = build_client(client, version)
            request_id = f"pqtk-compat-{uuid.uuid4().hex[:12]}"
            # `docker cp`, not a bind mount: it works with each Docker host.
            name = docker(
                "create", *network, "-e", f"PQTK_URL={args.url.rstrip('/')}",
                "-e", "PQTK_CA_FILE=/tmp/pqtk-ca.pem", "-e", f"PQTK_REQUEST_ID={request_id}",
                *(["-e", "PQTK_PQ=on"] if args.pq else []), image,
            ).stdout.strip()  # fmt: skip
            try:
                docker("cp", str(ca_file), f"{name}:/tmp/pqtk-ca.pem")
                run = docker("start", "-a", name, check=False, timeout=180)
            finally:
                docker("rm", "-f", name, check=False)
            identity = LINE.search(run.stdout)
            who = identity["client"] if identity else f"{client.name} {version.label}"
            result = "pass" if run.returncode == 0 else f"fails: {error_text(run.stdout, '')}"
            print(f"{who}: {result}  (/{request_id})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqtk-compat", description="Test TLS clients for post-quantum key exchange."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    own = commands.add_parser(
        "client-image", help="test your client image against pqtk-nginx under each profile"
    )
    own.add_argument("image", help="an image that follows the rules of clients/README.md")
    own.add_argument("--profile", action="append", choices=compat.PROFILES)
    own.add_argument("--pq", action="store_true", help="set PQTK_PQ=on for the client")
    endpoint = commands.add_parser(
        "endpoint", help="test the clients of the repository against your HTTPS endpoint"
    )
    endpoint.add_argument("url", help="for example https://service.example.com")
    endpoint.add_argument("--ca-file", required=True, help="a PEM file; the clients trust only it")
    endpoint.add_argument("--client", action="append", help="a directory of clients/; repeat it")
    endpoint.add_argument("--pq", action="store_true", help="set PQTK_PQ=on for each client")
    endpoint.add_argument("--docker-network", help="a Docker network that reaches the endpoint")
    args = parser.parse_args(argv)
    return _client_image(args) if args.command == "client-image" else _endpoint(args)


if __name__ == "__main__":
    sys.exit(main())
